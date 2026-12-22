//go:build fips140v1.0

package cose

// fips140MLDSA denies ML-DSA because Go Cryptographic Module v1.0 does not
// implement it: crypto/mldsa always fails when built against that module.
const fips140MLDSA = fips140NotApproved
