//go:build !fips140v1.0

package cose

// fips140MLDSA approves ML-DSA, which Go Cryptographic Module v1.26 and later
// implement. The build constraint matches the one in crypto/mldsa.
const fips140MLDSA = fips140Approved
