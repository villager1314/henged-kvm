/* SPDX-License-Identifier: GPL-2.0-only */
/* Architectural results with the operands below; checked against physical
 * AArch64 CRC instructions. Encodings leave Rn/Rm/Rd clear. */
#define SH_CRC_TEST_SEED 0xa5a5a5a589abcdefULL
#define SH_CRC_TEST_DATA 0xfedcba9876543210ULL
static const struct {
	unsigned int word, result;
} sh_crc32_cases[] = {
	{ 0x1ac04000, 0x2d8b4440 }, /* CRC32B */
	{ 0x1ac04400, 0xbe269b54 }, /* CRC32H */
	{ 0x1ac04800, 0xdebb20e3 }, /* CRC32W */
	{ 0x9ac04c00, 0x5d68c713 }, /* CRC32X */
	{ 0x1ac05000, 0xadf4f89c }, /* CRC32CB */
	{ 0x1ac05400, 0x0e9efe79 }, /* CRC32CH */
	{ 0x1ac05800, 0xb798b438 }, /* CRC32CW */
	{ 0x9ac05c00, 0xe43174ce }, /* CRC32CX */
};
