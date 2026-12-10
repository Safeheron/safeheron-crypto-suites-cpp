#include "crypto-suites/crypto-bn/bn.h"
#include "crypto-suites/crypto-curve/curve.h"
#include "crypto-suites/exception/safeheron_exceptions.h"
#include "crypto-suites/crypto-hash/sha256.h"
#include "crypto-suites/crypto-encode/hex.h"
#include "crypto-suites/crypto-ecies/auth_enc.h"
#include "crypto-suites/crypto-ecies/ecies.h"

using namespace safeheron::bignum;
using namespace safeheron::curve;
using namespace safeheron::hash;

namespace safeheron {
namespace ecies {

static const char kDomainTag[] = "SFH-AuthEnc-v1";

// I2OSP(8 * byte_len, 8): encode bit-length as 8-byte big-endian
static void EncodeBitLength(size_t byte_len, uint8_t out[8]) {
    uint64_t bit_len = (uint64_t)byte_len * 8;
    for (int i = 7; i >= 0; --i) {
        out[i] = (uint8_t)(bit_len & 0xFF);
        bit_len >>= 8;
    }
}

void AuthEnc::set_curve_type(CurveType curve_type) {
    curve_type_ = curve_type;
}

bool AuthEnc::Encrypt(const BN &local_priv, const CurvePoint &remote_pub, 
                      const unsigned char *in_plain, size_t in_plain_len,
                      unsigned char **out_cypher, size_t *out_cypher_len) {
    bool ok = true;
    uint8_t digest[32] = {0};
    unsigned char sig[64] = {0};
    std::string data_for_encrypt;
    std::string raw_cypher;
    CurveType c_type = remote_pub.GetCurveType();
    const Curve * curv = GetCurveParam(c_type);
    if(curv == nullptr) return false;

    if (!in_plain || in_plain_len <= 0) {
        return false;
    }

    // Get digest of olain data
    CSHA256 sha256;
    sha256.Write(in_plain, in_plain_len);
    sha256.Finalize(digest);

    try {
        // Sign
        safeheron::curve::ecdsa::Sign(c_type, local_priv, digest, sig);
    }
    catch(const safeheron::exception::OpensslException &e) {
        return false;
    }

    // Encrypt plain||sign
    ECIES ecies;
    ecies.set_curve_type(c_type);
    data_for_encrypt.append((const char*)in_plain, in_plain_len);
    data_for_encrypt.append((const char*)sig, 64);
    // AuthEnc keeps the random-IV Pack on purpose: the plaintext (msg||sig) is ECDSA-signed,
    // so tampering the (unauthenticated) IV only corrupts the plaintext and fails signature
    // verification -> not exploitable for silent tampering. Suppress the deprecation notice.
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
    ok = ecies.EncryptPack(remote_pub, data_for_encrypt, raw_cypher);
#pragma GCC diagnostic pop
    if (!ok) return false;

    // Construct the output
    *out_cypher_len = raw_cypher.length();
    *out_cypher = (unsigned char *) malloc(*out_cypher_len);
    memcpy(*out_cypher, raw_cypher.c_str(), raw_cypher.length());

    return true;
}

bool AuthEnc::Decrypt(const BN &local_priv, const CurvePoint &remote_pub, 
                      const unsigned char *in_cypher, size_t in_cypher_len,
                      unsigned char **out_plain, size_t *out_plain_len) {
    bool ok = true;
    std::string decrypted;
    std::string t_plain;
    unsigned char sig[64] = {0};
    CurveType c_type = remote_pub.GetCurveType();
    if(c_type == CurveType::INVALID_CURVE) return false;

    if (!in_cypher || in_cypher_len <= 0) {
        return false;
    }

    // Decrypt
    ECIES ecies;
    ecies.set_curve_type(c_type);
    // Same rationale as AuthEnc::Encrypt: the IV stays unauthenticated, but any IV tampering
    // corrupts the plaintext, which the outer ECDSA signature then rejects.
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
    ok = ecies.DecryptPack(local_priv, in_cypher, in_cypher_len, decrypted);
#pragma GCC diagnostic pop
    if (!ok) return false;

    // Get plain and sign from decrypted result
    if (decrypted.length() < 64) {
        return false;
    }
    t_plain.assign((const char*)decrypted.c_str(), decrypted.length() - 64);
    memcpy(sig, (const char*)(decrypted.c_str() + decrypted.length() - 64), 64);

    // Get digest of plain data
    uint8_t digest[32];
    CSHA256 sha256;
    sha256.Write((const unsigned char*)t_plain.c_str(), t_plain.length());
    sha256.Finalize(digest);

    // Verify signature
    try {
        ok = safeheron::curve::ecdsa::Verify(c_type, remote_pub, digest, sig);
        if (!ok) return false;
    }
    catch (const safeheron::exception::LocatedException &e) {
        return false;
    }

    *out_plain_len = t_plain.length();
    *out_plain = (unsigned char *) malloc(*out_plain_len);
    memcpy(*out_plain, t_plain.c_str(), t_plain.length());

    return true;
}

bool AuthEnc::Encrypt(const BN &local_priv, const CurvePoint &remote_pub, 
                      const std::string &in_plain, std::string &out_cypher) {
    uint8_t * t_cypher = nullptr;
    size_t t_cypher_len = 0;
    bool ok = Encrypt(local_priv, remote_pub, (unsigned char *)in_plain.c_str(), in_plain.length(), &t_cypher, &t_cypher_len);
    if(!ok) return false;
    out_cypher.assign((const char*)t_cypher, t_cypher_len);
    free(t_cypher);
    return true;
}

bool AuthEnc::Decrypt(const BN &local_priv, const CurvePoint &remote_pub, 
                      const std::string &in_cypher, std::string &out_plain) {
    unsigned char *t_plain = nullptr;
    size_t t_plain_len = 0;
    bool ok = Decrypt(local_priv, remote_pub, (const unsigned char *)in_cypher.c_str(), in_cypher.length(), &t_plain, &t_plain_len);
    if(!ok) return false;
    out_plain.assign((char *)t_plain, t_plain_len);
    free(t_plain);
    return true;
}

bool AuthEnc::EncryptS(const BN &local_priv, const CurvePoint &remote_pub, 
                      const unsigned char *in_plain, size_t in_plain_len,
                      unsigned char **out_cypher, size_t *out_cypher_len) {
    bool ok = true;
    uint8_t digest[32] = {0};
    unsigned char sig[64] = {0};
    std::string data_for_encrypt;
    std::string raw_cypher;
    CurveType c_type = remote_pub.GetCurveType();
    const Curve * curv = GetCurveParam(c_type);
    if(curv == nullptr) return false;

    if (!in_plain || in_plain_len <= 0) {
        return false;
    }

    if (!remote_pub.IsValid() || remote_pub.IsInfinity()) {
        return false;
    }

    // Domain-tagged: SHA256("SFH-AuthEnc-v1" || M || len(M) || pub33)
    // len(M) = I2OSP(8 * |M|, 8): 8-byte big-endian bit length
    uint8_t pub33[33];
    remote_pub.EncodeCompressed(pub33);
    uint8_t len_tag[8];
    EncodeBitLength(in_plain_len, len_tag);
    CSHA256 sha256;
    sha256.Write((const unsigned char*)kDomainTag, sizeof(kDomainTag) - 1);
    sha256.Write(in_plain, in_plain_len);
    sha256.Write(len_tag, 8);
    sha256.Write(pub33, 33);
    sha256.Finalize(digest);

    try {
        // Sign
        safeheron::curve::ecdsa::Sign(c_type, local_priv, digest, sig);
    }
    catch(const safeheron::exception::OpensslException &e) {
        return false;
    }

    // Encrypt plain||sign
    ECIES ecies;
    ecies.set_curve_type(c_type);
    data_for_encrypt.append((const char*)in_plain, in_plain_len);
    data_for_encrypt.append((const char*)sig, 64);

    ok = ecies.EncryptPackIV0(remote_pub, data_for_encrypt, raw_cypher);
    if (!ok) return false;

    // Construct the output
    *out_cypher_len = raw_cypher.length();
    *out_cypher = (unsigned char *) malloc(*out_cypher_len);
    memcpy(*out_cypher, raw_cypher.c_str(), raw_cypher.length());

    return true;
}

bool AuthEnc::DecryptS(const BN &local_priv, const CurvePoint &remote_pub, 
                      const unsigned char *in_cypher, size_t in_cypher_len,
                      unsigned char **out_plain, size_t *out_plain_len) {
    bool ok = true;
    std::string decrypted;
    std::string t_plain;
    unsigned char sig[64] = {0};
    CurveType c_type = remote_pub.GetCurveType();
    if(c_type == CurveType::INVALID_CURVE) return false;

    if (!in_cypher || in_cypher_len <= 0) {
        return false;
    }

    // Decrypt
    ECIES ecies;
    ecies.set_curve_type(c_type);

    ok = ecies.DecryptPackIV0(local_priv, in_cypher, in_cypher_len, decrypted);
    if (!ok) return false;

    // Get plain and sign from decrypted result
    if (decrypted.length() < 64) {
        return false;
    }
    t_plain.assign((const char*)decrypted.c_str(), decrypted.length() - 64);
    memcpy(sig, (const char*)(decrypted.c_str() + decrypted.length() - 64), 64);

    // Get digest of plain data and receiver's public key (local_priv * G)
    const Curve * curv = GetCurveParam(c_type);
    if(curv == nullptr) return false;
    if ((local_priv % curv->n).IsZero()) {
        return false;
    }
    CurvePoint local_pub = curv->g * local_priv;
    uint8_t pub33[33];
    local_pub.EncodeCompressed(pub33);
    // Domain-tagged: SHA256("SFH-AuthEnc-v1" || M || len(M) || pub33)
    uint8_t len_tag[8];
    EncodeBitLength(t_plain.length(), len_tag);
    uint8_t digest[32];
    CSHA256 sha256;
    sha256.Write((const unsigned char*)kDomainTag, sizeof(kDomainTag) - 1);
    sha256.Write((const unsigned char*)t_plain.c_str(), t_plain.length());
    sha256.Write(len_tag, 8);
    sha256.Write(pub33, 33);
    sha256.Finalize(digest);

    // Verify signature
    try {
        ok = safeheron::curve::ecdsa::Verify(c_type, remote_pub, digest, sig);
        if (!ok) return false;
    }
    catch (const safeheron::exception::LocatedException &e) {
        return false;
    }

    *out_plain_len = t_plain.length();
    *out_plain = (unsigned char *) malloc(*out_plain_len);
    memcpy(*out_plain, t_plain.c_str(), t_plain.length());

    return true;
}

bool AuthEnc::EncryptS(const BN &local_priv, const CurvePoint &remote_pub, 
                      const std::string &in_plain, std::string &out_cypher) {
    uint8_t * t_cypher = nullptr;
    size_t t_cypher_len = 0;
    bool ok = EncryptS(local_priv, remote_pub, (unsigned char *)in_plain.c_str(), in_plain.length(), &t_cypher, &t_cypher_len);
    if(!ok) return false;
    out_cypher.assign((const char*)t_cypher, t_cypher_len);
    free(t_cypher);
    return true;
}

bool AuthEnc::DecryptS(const BN &local_priv, const CurvePoint &remote_pub, 
                      const std::string &in_cypher, std::string &out_plain) {
    unsigned char *t_plain = nullptr;
    size_t t_plain_len = 0;
    bool ok = DecryptS(local_priv, remote_pub, (const unsigned char *)in_cypher.c_str(), in_cypher.length(), &t_plain, &t_plain_len);
    if(!ok) return false;
    out_plain.assign((char *)t_plain, t_plain_len);
    free(t_plain);
    return true;
}

}
}
