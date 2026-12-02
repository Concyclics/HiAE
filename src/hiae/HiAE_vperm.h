/*
 * Vector-permute AES round (Hamburg's vpaes technique), shared by the
 * SSSE3-VPERM (x86-64 PSHUFB) and NEON-VPERM (AArch64 TBL) backends. Only
 * 16-entry byte table lookups, XOR, AND and shifts: constant-time, with no
 * data-dependent memory access. Tables and formulas from the SIMD128 path of
 * libhiae's softaes.h (MIT, see licenses/libhiae-LICENSE).
 *
 * The including file defines:
 *   VP_T                 a 16 x 8-bit vector type
 *   VP_LOAD(p)           load 16 bytes
 *   VP_SHUF(table, idx)  out[j] = idx[j] < 16 ? table[idx[j]] : 0 for idx[j] < 16 or >= 0x80
 *   VP_XOR(a, b), VP_AND(a, b)
 *   VP_SHR4(x)           every byte shifted right by 4 (upper bits may be garbage)
 *
 * The table lookups only ever see indices in 0..15 or 0x80..0x8f, where PSHUFB
 * and TBL agree (out-of-range TBL indices and PSHUFB indices with bit 7 set
 * both give 0).
 */
#ifndef HIAE_VPERM_H
#define HIAE_VPERM_H

/*
 * Rows: input transform to the GF(16)^2 tower basis, inversion tables, S-box
 * output transforms (and their xtime doubles, which replace the xtime of
 * MixColumns), four ShiftRows + column-rotate permutations, splat masks.
 */
HIAE_ALIGN(64) static const uint8_t hiae_vperm_tables[14][16] = {
    { 0x00, 0x70, 0x2a, 0x5a, 0x98, 0xe8, 0xb2, 0xc2, 0x08, 0x78, 0x22, 0x52, 0x90, 0xe0, 0xba,
      0xca }, /* ipt_lo */
    { 0x00, 0x4d, 0x7c, 0x31, 0x7d, 0x30, 0x01, 0x4c, 0x81, 0xcc, 0xfd, 0xb0, 0xfc, 0xb1, 0x80,
      0xcd }, /* ipt_hi */
    { 0x80, 0x01, 0x08, 0x0d, 0x0f, 0x06, 0x05, 0x0e, 0x02, 0x0c, 0x0b, 0x0a, 0x09, 0x03, 0x07,
      0x04 }, /* inv */
    { 0x80, 0x07, 0x0b, 0x0f, 0x06, 0x0a, 0x04, 0x01, 0x09, 0x08, 0x05, 0x02, 0x0c, 0x0e, 0x0d,
      0x03 }, /* inva */
    { 0x00, 0xc7, 0xbd, 0x6f, 0x17, 0x6d, 0xd2, 0xd0, 0x78, 0xa8, 0x02, 0xc5, 0x7a, 0xbf, 0xaa,
      0x15 }, /* sbo_u */
    { 0x00, 0x6a, 0xbb, 0x5f, 0xa5, 0x74, 0xe4, 0xcf, 0xfa, 0x35, 0x2b, 0x41, 0xd1, 0x90, 0x1e,
      0x8e }, /* sbo_t */
    { 0x00, 0x95, 0x61, 0xde, 0x2e, 0xda, 0xbf, 0xbb, 0xf0, 0x4b, 0x04, 0x91, 0xf4, 0x65, 0x4f,
      0x2a }, /* sbo2_u = xtime(sbo_u) */
    { 0x00, 0xd4, 0x6d, 0xbe, 0x51, 0xe8, 0xd3, 0x85, 0xef, 0x6a, 0x56, 0x82, 0xb9, 0x3b, 0x3c,
      0x07 }, /* sbo2_t = xtime(sbo_t) */
    { 0x00, 0x05, 0x0a, 0x0f, 0x04, 0x09, 0x0e, 0x03, 0x08, 0x0d, 0x02, 0x07, 0x0c, 0x01, 0x06,
      0x0b }, /* ShiftRows */
    { 0x05, 0x0a, 0x0f, 0x00, 0x09, 0x0e, 0x03, 0x04, 0x0d, 0x02, 0x07, 0x08, 0x01, 0x06, 0x0b,
      0x0c }, /* ShiftRows + column rotate 1 */
    { 0x0a, 0x0f, 0x00, 0x05, 0x0e, 0x03, 0x04, 0x09, 0x02, 0x07, 0x08, 0x0d, 0x06, 0x0b, 0x0c,
      0x01 }, /* ShiftRows + column rotate 2 */
    { 0x0f, 0x00, 0x05, 0x0a, 0x03, 0x04, 0x09, 0x0e, 0x07, 0x08, 0x0d, 0x02, 0x0b, 0x0c, 0x01,
      0x06 }, /* ShiftRows + column rotate 3 */
    { 0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f, 0x0f,
      0x0f }, /* 0x0f splat */
    { 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63, 0x63,
      0x63 }, /* 0x63 splat (S-box affine constant) */
};

/*
 * One AES round with a zero key, without the S-box affine constant: returns
 * AESL(x) ^ 0x63..63. A uniform 0x63 is invariant under ShiftRows and
 * MixColumns, so omitting it from SubBytes is a plain XOR on the result.
 */
static inline VP_T
hiae_vperm_aesl_nc(const VP_T x)
{
    const VP_T ipt_lo = VP_LOAD(hiae_vperm_tables[0]);
    const VP_T ipt_hi = VP_LOAD(hiae_vperm_tables[1]);
    const VP_T inv    = VP_LOAD(hiae_vperm_tables[2]);
    const VP_T inva   = VP_LOAD(hiae_vperm_tables[3]);
    const VP_T sbo_u  = VP_LOAD(hiae_vperm_tables[4]);
    const VP_T sbo_t  = VP_LOAD(hiae_vperm_tables[5]);
    const VP_T sbo2_u = VP_LOAD(hiae_vperm_tables[6]);
    const VP_T sbo2_t = VP_LOAD(hiae_vperm_tables[7]);
    const VP_T mc0    = VP_LOAD(hiae_vperm_tables[8]);
    const VP_T mc1    = VP_LOAD(hiae_vperm_tables[9]);
    const VP_T mc2    = VP_LOAD(hiae_vperm_tables[10]);
    const VP_T mc3    = VP_LOAD(hiae_vperm_tables[11]);
    const VP_T s0f    = VP_LOAD(hiae_vperm_tables[12]);

    /* to the tower basis */
    const VP_T lo = VP_AND(x, s0f);
    const VP_T hi = VP_AND(VP_SHR4(x), s0f);
    const VP_T t  = VP_XOR(VP_SHUF(ipt_lo, lo), VP_SHUF(ipt_hi, hi));

    /* GF(16)^2 inversion */
    const VP_T k   = VP_AND(t, s0f);
    const VP_T i   = VP_AND(VP_SHR4(t), s0f);
    const VP_T j   = VP_XOR(k, i);
    const VP_T ak  = VP_SHUF(inva, k);
    const VP_T iak = VP_XOR(VP_SHUF(inv, i), ak);
    const VP_T jak = VP_XOR(VP_SHUF(inv, j), ak);
    const VP_T io  = VP_XOR(VP_SHUF(inv, iak), j);
    const VP_T jo  = VP_XOR(VP_SHUF(inv, jak), i);

    /* SubBytes output a and its double a2, standard basis, constant omitted */
    const VP_T a  = VP_XOR(VP_SHUF(sbo_u, io), VP_SHUF(sbo_t, jo));
    const VP_T a2 = VP_XOR(VP_SHUF(sbo2_u, io), VP_SHUF(sbo2_t, jo));

    /* ShiftRows and MixColumns: 2*v ^ 3*rot1(v) ^ rot2(v) ^ rot3(v) */
    const VP_T m0 = VP_SHUF(a2, mc0);
    const VP_T m1 = VP_SHUF(VP_XOR(a, a2), mc1);
    const VP_T m2 = VP_SHUF(a, mc2);
    const VP_T m3 = VP_SHUF(a, mc3);

    return VP_XOR(VP_XOR(m0, m1), VP_XOR(m2, m3));
}

static inline VP_T
hiae_vperm_c63(void)
{
    return VP_LOAD(hiae_vperm_tables[13]);
}

/* Primitives for HiAE_soft_body.h */
#define AESL_NC(x)     hiae_vperm_aesl_nc(x)
#define XAESL_NC(x, y) hiae_vperm_aesl_nc(VP_XOR((x), (y)))
#define AESL_C63()     hiae_vperm_c63()
#define XAESL(x, y)    VP_XOR(hiae_vperm_aesl_nc(VP_XOR((x), (y))), hiae_vperm_c63())

#endif /* HIAE_VPERM_H */
