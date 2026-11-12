/**
 * IETF 8709
 * Ed25519 and Ed448 Public Key Algorithms for the Secure Shell (SSH) Protocol
 */

#ifndef SFEHERON_CURVE_EdDSA_H
#define SFEHERON_CURVE_EdDSA_H

#include "crypto-suites/crypto-bn/bn.h"
#include "crypto-suites/crypto-curve/curve.h"

namespace safeheron{
namespace curve {
namespace eddsa {

/**
 * Sign a message with a secret key, as defined in RFC 8032.
 *
 * The secret is the 32-byte seed (the RFC 8032 private key), not the private scalar:
 * the scalar a and the nonce prefix are derived from SHA-512(seed), so the public key is
 * clamp(SHA-512(seed)[0..32]) * B. The nonce is deterministic: r = SHA-512(prefix || msg).
 * Use this function for standard single-party Ed25519 keys.
 *
 * @param[in] c_type type of elliptic curve.
 * @param[in] secret 32-byte seed, read as a little-endian integer.
 * @param[in] pub public key derived from the secret. An exception is thrown if it does not match.
 * @param[in] msg message
 * @param[in] len length of message
 * @return signature in bytes.
 */
std::string Sign(const CurveType c_type,
                 const safeheron::bignum::BN &secret,
                 const CurvePoint &pub,
                 const uint8_t *msg, size_t len);

/**
 * Sign a message with a private scalar.
 *
 * The private key is the scalar a itself, not an RFC 8032 seed, and the public key is a * B.
 * This is for keys that have no seed, such as keys derived by MPC / threshold protocols or
 * by HD derivation. The nonce is r = SHA-512(random || a || msg) mod n, so signing the same
 * message twice gives different signatures. The signature verifies with standard Ed25519.
 *
 * Note: the same 32-byte value gives different public keys in the two Sign functions,
 * so a seed must not be passed as priv here, and a scalar must not be passed as secret above.
 *
 * @param[in] c_type type of elliptic curve.
 * @param[in] priv private scalar.
 * @param[in] msg message
 * @param[in] len length of message
 * @return signature in bytes.
 */
std::string Sign(const CurveType c_type,
                 const safeheron::bignum::BN &priv,
                 const uint8_t *msg, size_t len);

/**
 * Verify a signature.
 * @param[in] c_type type of elliptic curve.
 * @param[in] pub public key
 * @param[in] sig signature
 * @param[in] msg message
 * @param[in] len length of message
 * @return true on success, false on error.
 */
bool Verify(const CurveType c_type,
            const CurvePoint &pub,
            const uint8_t *sig,
            const uint8_t *msg, size_t len);

};
};
};

#endif //SFEHERON_CURVE_EdDSA_H
