#include <google/protobuf/util/json_util.h>
#include "crypto-suites/crypto-hash/safe_hash256.h"
#include "crypto-suites/crypto-bn/rand.h"
#include "crypto-suites/crypto-paillier/pail.h"
#include "crypto-suites/crypto-encode/base64.h"
#include "crypto-suites/exception/located_exception.h"
#include "crypto-suites/crypto-zkp/pail/pail_enc_range_proof_v3.h"
#include "crypto-suites/common/custom_assert.h"

using std::string;
using std::vector;
using safeheron::bignum::BN;
using safeheron::curve::CurvePoint;
using safeheron::hash::CSafeHash256;
using safeheron::pail::PailPubKey;
using safeheron::pail::PailPrivKey;
using google::protobuf::util::Status;
using google::protobuf::util::MessageToJsonString;
using google::protobuf::util::JsonStringToMessage;
using google::protobuf::util::JsonPrintOptions;
using google::protobuf::util::JsonParseOptions;
using namespace safeheron::encode;
using namespace safeheron::rand;

namespace safeheron{
namespace zkp {
namespace pail {

static bool is_bit_set(const uint8_t* bytes, uint32_t bit_index) {
    uint32_t byte_index = bit_index >> 3; // byte_index = bit_index / 8
    uint8_t bit_offset = bit_index & 7; // bit_offset = bit_index % 8
    return (bytes[byte_index] >> bit_offset) & 0x01;
}

// Check 0 < v < m and gcd(v, n) == 1
static bool is_coprime_in_range(const BN &v, const BN &m, const BN &n) {
    return (v > 0) && (v < m) && (v.Gcd(n) == 1);
}

void PailEncRangeProof_V3::Prove(const PailEncRangeStatement_V3 &statement, const PailEncRangeWitness_V3 &witness) {
    ASSERT_THROW(CSafeHash256::OUTPUT_SIZE * 8 >= SECURITY_PARAMETER);
    ASSERT_THROW(statement.pail_pub_.n().BitLength() >= 2046);
    const BN l = statement.l_;
    const BN double_l = statement.l_ * 2;
    const BN double_l_plus_1 = double_l + 1;

    c1_arr_.clear();
    c2_arr_.clear();
    z_arr_.clear();

    // Switches w1 and w2 randomly
    uint8_t random_bytes[(SECURITY_PARAMETER + 7) / 8];
    RandomBytes(random_bytes, sizeof(random_bytes));

    std::vector<Z_Struct> tmp_z_arr;
    for (uint32_t i = 0; i < SECURITY_PARAMETER; ++i) {
        tmp_z_arr.emplace_back(Z_Struct());

        // Sample w1 in [l, 2l], w2 = w1 - l
        // RandomBNInRange samples random number in the range [min, max), but we need w1 to be in the range [l. 2l]
        tmp_z_arr[i].w1_ = RandomBNInRange(l, double_l_plus_1);
        tmp_z_arr[i].w2_ = tmp_z_arr[i].w1_ - l;

        if (is_bit_set(random_bytes, i)) {
            BN tmp = tmp_z_arr[i].w1_;
            tmp_z_arr[i].w1_ = tmp_z_arr[i].w2_;
            tmp_z_arr[i].w2_ = tmp;
        }

        // Sample r1, r2 in ZN*
        tmp_z_arr[i].r1_ = RandomBNLtCoPrime(statement.pail_pub_.n());
        tmp_z_arr[i].r2_ = RandomBNLtCoPrime(statement.pail_pub_.n());

        // Compute c1 = Enc(pail_pub, w1, r1)
        c1_arr_.emplace_back(BN());
        c1_arr_[i] = statement.pail_pub_.EncryptWithR(tmp_z_arr[i].w1_, tmp_z_arr[i].r1_);

        // Compute c2 = Enc(pail_pub, w2, r2)
        c2_arr_.emplace_back(BN());
        c2_arr_[i] = statement.pail_pub_.EncryptWithR(tmp_z_arr[i].w2_, tmp_z_arr[i].r2_);
    }

    // e = H(statement.l_ || statement.pail_pub_ || statement.c_ || c1_arr[1] || c2_arr[1] || c1_arr[2] || c2_arr[2] || ... || c1_arr[n]|| c2_arr[n])
    CSafeHash256 sha256;
    uint8_t sha256_digest[CSafeHash256::OUTPUT_SIZE];
    string str;
    if(!salt_.empty()) {
        sha256.Write((const uint8_t *)(salt_.c_str()), salt_.length());
    }
    statement.l_.ToBytesBE(str);
    sha256.Write((const uint8_t *)(str.c_str()), str.length());
    statement.pail_pub_.n().ToBytesBE(str);
    sha256.Write((const uint8_t *)(str.c_str()), str.length());
    statement.c_.ToBytesBE(str);
    sha256.Write((const uint8_t *)(str.c_str()), str.length());
    for (uint32_t i = 0; i < SECURITY_PARAMETER; ++i) {
        c1_arr_[i].ToBytesBE(str);
        sha256.Write((const uint8_t *)(str.c_str()), str.length());
        c2_arr_[i].ToBytesBE(str);
        sha256.Write((const uint8_t *)(str.c_str()), str.length());
    }
    sha256.Finalize(sha256_digest);

    z_arr_.resize(SECURITY_PARAMETER);
    for (uint32_t i = 0; i < SECURITY_PARAMETER; ++i) {
        // If the bit is set, output {j, masked_x, masked_r} and make sure the masked_x in [l, 2l]
        // or else output {w1, w2, r1, r2}
        if(is_bit_set(sha256_digest, i)){
            // Choose either z_arr[i].w1_ or z_arr[i].w2_ to make the value of masked_x_ in the range [l, 2l]
            // and set the value of j to 1 or 2 accordingly
            BN tmp = witness.x_ + tmp_z_arr[i].w1_;
            if( l <= tmp && tmp <= double_l) {
                z_arr_[i].j_ = 1;
                z_arr_[i].masked_x_ = tmp;
                z_arr_[i].masked_r_ = (witness.r_ * tmp_z_arr[i].r1_) % statement.pail_pub_.n();
            } else {
                z_arr_[i].j_ = 2;
                z_arr_[i].masked_x_ = witness.x_ + tmp_z_arr[i].w2_;
                z_arr_[i].masked_r_ = (witness.r_ * tmp_z_arr[i].r2_) % statement.pail_pub_.n();
            }
        } else {
            z_arr_[i].j_ = 0;
            z_arr_[i].w1_ = tmp_z_arr[i].w1_;
            z_arr_[i].w2_ = tmp_z_arr[i].w2_;
            z_arr_[i].r1_ = tmp_z_arr[i].r1_;
            z_arr_[i].r2_ = tmp_z_arr[i].r2_;
        }
    }
}

bool PailEncRangeProof_V3::Verify(const PailEncRangeStatement_V3 &statement) const {
    if(statement.pail_pub_.n().BitLength() < 2046)return false;
    if(c1_arr_.size() != SECURITY_PARAMETER) return false;
    if(c2_arr_.size() != SECURITY_PARAMETER) return false;
    if(z_arr_.size() != SECURITY_PARAMETER) return false;

    const BN &N = statement.pail_pub_.n();
    const BN &NSqr = statement.pail_pub_.n_sqr();

    // c, c1, c2 must be in Z*_{N^2}
    if(!is_coprime_in_range(statement.c_, NSqr, N)) return false;
    for (uint32_t i = 0; i < SECURITY_PARAMETER; ++i) {
        if(!is_coprime_in_range(c1_arr_[i], NSqr, N)) return false;
        if(!is_coprime_in_range(c2_arr_[i], NSqr, N)) return false;
    }

    const BN l = statement.l_;
    const BN double_l = statement.l_ * 2;

    // e = H(statement.l_ || statement.pail_pub_ || statement.c_ || c1_arr[1] || c2_arr[1] || c1_arr[2] || c2_arr[2] || ... || c1_arr[n]|| c2_arr[n])
    CSafeHash256 sha256;
    uint8_t sha256_digest[CSafeHash256::OUTPUT_SIZE];
    string str;
    if(!salt_.empty()) {
        sha256.Write((const uint8_t *)(salt_.c_str()), salt_.length());
    }
    statement.l_.ToBytesBE(str);
    sha256.Write((const uint8_t *)(str.c_str()), str.length());
    statement.pail_pub_.n().ToBytesBE(str);
    sha256.Write((const uint8_t *)(str.c_str()), str.length());
    statement.c_.ToBytesBE(str);
    sha256.Write((const uint8_t *)(str.c_str()), str.length());
    for (uint32_t i = 0; i < SECURITY_PARAMETER; ++i) {
        c1_arr_[i].ToBytesBE(str);
        sha256.Write((const uint8_t *)(str.c_str()), str.length());
        c2_arr_[i].ToBytesBE(str);
        sha256.Write((const uint8_t *)(str.c_str()), str.length());
    }
    sha256.Finalize(sha256_digest);

    bool ok = true;
    for (uint32_t i = 0; i < SECURITY_PARAMETER; ++i) {
        if(is_bit_set(sha256_digest, i)){
            // If the bit is set, check:
            // - j == 1 || j == 2
            // - masked_x in [l, 2l]
            // - Enc(pub, masked_x, masked_r) == HAdd(c, c1) if j = 1
            // - Enc(pub, masked_x, masked_r) == HAdd(c, c2) if j = 2

            if(z_arr_[i].j_ != 1 && z_arr_[i].j_ != 2) return false;

            ok = (l <= z_arr_[i].masked_x_) && (z_arr_[i].masked_x_ <= double_l);
            if(!ok) return false;

            // masked_r must be in Z*_N
            if(!is_coprime_in_range(z_arr_[i].masked_r_, N, N)) return false;

            if(z_arr_[i].j_ == 1){
                BN c_plus_c1 = statement.pail_pub_.HomomorphicAdd(statement.c_, c1_arr_[i]);
                ok = c_plus_c1 == statement.pail_pub_.EncryptWithR(z_arr_[i].masked_x_, z_arr_[i].masked_r_);
                if(!ok) return false;
            } else{
                BN c_plus_c2 = statement.pail_pub_.HomomorphicAdd(statement.c_, c2_arr_[i]);
                ok = c_plus_c2 == statement.pail_pub_.EncryptWithR(z_arr_[i].masked_x_, z_arr_[i].masked_r_);
                if(!ok) return false;
            }
        } else{
            // If the bit is not set, check:
            // - one of the case below is true:
            //   - w1 in [l, 2l] && w2 in [0, l]
            //   - w1 in [0, l] && w2 in [l, 2l]
            // - c1 == Enc(pub, w1, r1)
            // - c2 == Enc(pub, w2, r2)
            bool w1_in_range_l_2l = (l <= z_arr_[i].w1_) && (z_arr_[i].w1_ <= double_l);
            bool w1_in_range_0_l = (z_arr_[i].w1_ >= 0) && (z_arr_[i].w1_ <= l);

            bool w2_in_range_l_2l = (l <= z_arr_[i].w2_) && (z_arr_[i].w2_ <= double_l);
            bool w2_in_range_0_l = (BN(0) <= z_arr_[i].w2_) && (z_arr_[i].w2_ <= l);

            ok = (w1_in_range_l_2l && w2_in_range_0_l) || (w1_in_range_0_l && w2_in_range_l_2l);
            if(!ok) return false;

            // r1, r2 must be in Z*_N
            if(!is_coprime_in_range(z_arr_[i].r1_, N, N)) return false;
            if(!is_coprime_in_range(z_arr_[i].r2_, N, N)) return false;

            ok = c1_arr_[i] == statement.pail_pub_.EncryptWithR(z_arr_[i].w1_, z_arr_[i].r1_);
            if(!ok) return false;

            ok = c2_arr_[i] == statement.pail_pub_.EncryptWithR(z_arr_[i].w2_, z_arr_[i].r2_);
            if(!ok) return false;
        }
    }
    return true;
}

bool PailEncRangeProof_V3::ToProtoObject(safeheron::proto::PailEncRangeProof_V3 &proof) const {
    if(c1_arr_.size() < SECURITY_PARAMETER) return false;
    if(c2_arr_.size() < SECURITY_PARAMETER) return false;
    if(z_arr_.size() < SECURITY_PARAMETER) return false;

    for(size_t i = 0; i < SECURITY_PARAMETER; ++i){
        string str;
        c1_arr_[i].ToHexStr(str);
        proof.add_c1_arr(str);
        c2_arr_[i].ToHexStr(str);
        proof.add_c2_arr(str);
        safeheron::proto::PailEncRangeProof_V3_Z *z = proof.add_z_arr();
        if(z_arr_[i].j_ == 0){
            z_arr_[i].w1_.ToHexStr(str);
            z->set_w1(str);
            z_arr_[i].w2_.ToHexStr(str);
            z->set_w2(str);
            z_arr_[i].r1_.ToHexStr(str);
            z->set_r1(str);
            z_arr_[i].r2_.ToHexStr(str);
            z->set_r2(str);
        } else{
            z->set_j(z_arr_[i].j_);
            z_arr_[i].masked_x_.ToHexStr(str);
            z->set_masked_x(str);
            z_arr_[i].masked_r_.ToHexStr(str);
            z->set_masked_r(str);
        }
    }

    return true;
}

bool PailEncRangeProof_V3::FromProtoObject(const safeheron::proto::PailEncRangeProof_V3 &proof) {
    if( (uint32_t)proof.c1_arr_size() < SECURITY_PARAMETER) return false;
    if( (uint32_t)proof.c2_arr_size() < SECURITY_PARAMETER) return false;
    if( (uint32_t)proof.z_arr_size() < SECURITY_PARAMETER) return false;

    safeheron::proto::CurvePoint point;

    c1_arr_.clear();
    c2_arr_.clear();
    z_arr_.clear();

    // Each array is read with its own size; lengths are checked in Verify
    for(int i = 0; i < proof.c1_arr_size(); ++i){
        BN c1 = BN::FromHexStr(proof.c1_arr(i));
        c1_arr_.push_back(c1);
    }
    for(int i = 0; i < proof.c2_arr_size(); ++i){
        BN c2 = BN::FromHexStr(proof.c2_arr(i));
        c2_arr_.push_back(c2);
    }

    for(int i = 0; i < proof.z_arr_size(); ++i){
        z_arr_.emplace_back(Z_Struct());
        uint32_t j = proof.z_arr(i).j();
        if(j == 0){
            BN num;
            const string &w1_hex = proof.z_arr(i).w1();
            if(w1_hex.empty()) return false;
            num = BN::FromHexStr(w1_hex);
            z_arr_[i].w1_ = num;

            const string &w2_hex = proof.z_arr(i).w2();
            if(w2_hex.empty()) return false;
            num = BN::FromHexStr(w2_hex);
            z_arr_[i].w2_ = num;

            const string &r1_hex = proof.z_arr(i).r1();
            if(r1_hex.empty()) return false;
            num = BN::FromHexStr(r1_hex);
            z_arr_[i].r1_ = num;

            const string &r2_hex = proof.z_arr(i).r2();
            if(r2_hex.empty()) return false;
            num = BN::FromHexStr(r2_hex);
            z_arr_[i].r2_ = num;
        }else{
            z_arr_[i].j_ = j;
            BN num;
            const string &masked_x_hex = proof.z_arr(i).masked_x();
            if(masked_x_hex.empty()) return false;
            num = BN::FromHexStr(masked_x_hex);
            z_arr_[i].masked_x_ = num;

            const string &masked_r_hex = proof.z_arr(i).masked_r();
            if(masked_r_hex.empty()) return false;
            num = BN::FromHexStr(masked_r_hex);
            z_arr_[i].masked_r_ = num;
        }
    }

    return true;
}

bool PailEncRangeProof_V3::ToBase64(string &b64) const {
    bool ok = true;
    b64.clear();
    safeheron::proto::PailEncRangeProof_V3 proto_object;
    ok = ToProtoObject(proto_object);
    if (!ok) return false;

    string proto_bin = proto_object.SerializeAsString();
    b64 = base64::EncodeToBase64(proto_bin, true);
    return true;
}

bool PailEncRangeProof_V3::FromBase64(const string &b64) {
    bool ok = true;

    string data = base64::DecodeFromBase64(b64);

    safeheron::proto::PailEncRangeProof_V3 proto_object;
    ok = proto_object.ParseFromString(data);
    if (!ok) return false;

    return FromProtoObject(proto_object);
}

bool PailEncRangeProof_V3::ToJsonString(string &json_str) const {
    bool ok = true;
    json_str.clear();
    safeheron::proto::PailEncRangeProof_V3 proto_object;
    ok = ToProtoObject(proto_object);
    if (!ok) return false;

    JsonPrintOptions jp_option;
    jp_option.add_whitespace = true;
    Status stat = MessageToJsonString(proto_object, &json_str, jp_option);
    if (!stat.ok()) return false;

    return true;
}

bool PailEncRangeProof_V3::FromJsonString(const string &json_str) {
    safeheron::proto::PailEncRangeProof_V3 proto_object;
    google::protobuf::util::JsonParseOptions jp_option;
    jp_option.ignore_unknown_fields = true;
    Status stat = JsonStringToMessage(json_str, &proto_object);
    if (!stat.ok()) return false;

    return FromProtoObject(proto_object);
}

}
}
}
