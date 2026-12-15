// Known-answer tests for the parsers the fuzz targets reach, built with normal flags. Prints one
// "PASS <name>" / "FAIL <name> ..." line per check; mayhem/test.sh counts them.
#include <cmath>
#include <cstdio>
#include <cstring>
#include <exception>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

#include <QImage>

#include "Decoder.h"
#include "openpgp.h"
#include "zxcvbn.h"

static int g_fail;
static void check(const char *name, bool ok, const std::string &detail = "") {
  if (ok) std::printf("PASS %s\n", name);
  else { std::printf("FAIL %s %s\n", name, detail.c_str()); ++g_fail; }
}

static std::string slurp(const std::string &path) {
  std::ifstream f(path, std::ios::binary);
  if (!f) throw std::runtime_error("cannot read " + path);
  return std::string(std::istreambuf_iterator<char>(f), {});
}

static double entropy(const char *pw, std::string *kinds = nullptr) {
  static const char *dict[] = {"monero", "fluffypony", nullptr};
  ZxcMatch_t *info = nullptr;
  const double e = ZxcvbnMatch(pw, dict, &info);
  if (kinds)
    for (ZxcMatch_t *m = info; m; m = m->Next)
      *kinds += std::to_string(m->Type) + "/" + std::to_string(m->Begin) + "/" + std::to_string(m->Length) + ",";
  ZxcvbnFreeInfo(info);
  return e;
}

int main(int argc, char **argv) {
  const std::string dir = argc > 1 ? argv[1] : "mayhem/testdata";

  // zxcvbn: dictionary words are weak, random strings strong, user-dict words weakest.
  const double e_password = entropy("password");
  const double e_l33t = entropy("p@ssw0rd");
  const double e_user = entropy("monero");
  const double e_random = entropy("q7#Vz!9Lk$2mWx&4Rt");
  char buf[256];
  std::snprintf(buf, sizeof buf, "password=%.3f p@ssw0rd=%.3f monero=%.3f random=%.3f", e_password, e_l33t, e_user, e_random);
  std::printf("zxcvbn %s\n", buf);
  check("zxcvbn_dictionary_word_weak", e_password > 0.5 && e_password < 8.0, buf);
  check("zxcvbn_l33t_word_weak", e_l33t > e_password && e_l33t < 16.0, buf);
  check("zxcvbn_user_dict_word_weakest", e_user < e_password, buf);
  check("zxcvbn_random_strong", e_random > 60.0, buf);
  // Match breakdown: <type>/<begin>/<length> for each part of the best path.
  std::string seq;
  entropy("acegikmoqs", &seq);
  check("zxcvbn_sequence_match", seq == "7/0/10,", seq);
  std::string date;
  entropy("19871231x", &date);
  check("zxcvbn_date_match", date.rfind("9/0/4,", 0) == 0, date);

  // openpgp: the maintainer key and a real signed hashes.txt.
  try {
    check("openpgp_initialize", openpgp::initialize());
    const openpgp::public_key_block keys(slurp(dir + "/binaryfate.asc"));
    check("openpgp_pubkey_user_id", keys.user_id() == "binaryFate <binaryfate@getmonero.org>", keys.user_id());
    check("openpgp_pubkey_rsa4096", !keys.empty() && keys[0].bits() == 4096,
          keys.empty() ? "no keys" : std::to_string(keys[0].bits()));
    const std::string signed_msg = slurp(dir + "/hashes.txt");
    const openpgp::message_armored message(signed_msg);
    const openpgp::signature_rsa sig = openpgp::signature_rsa::from_armored(signed_msg);
    bool good = false;
    for (const auto &k : keys) good = good || sig.verify(message, k);
    check("openpgp_verify_genuine_hashes", good);
    std::string tampered = signed_msg;
    const size_t at = tampered.find("monero-");
    if (at != std::string::npos) tampered[at] = 'M';
    const openpgp::message_armored bad_message(tampered);
    bool bad = false;
    for (const auto &k : keys) bad = bad || sig.verify(bad_message, k);
    check("openpgp_reject_tampered_hashes", at != std::string::npos && !bad);
    const openpgp::public_key_block other(slurp(dir + "/luigi1111.asc"));
    bool wrong = false;
    for (const auto &k : other) wrong = wrong || sig.verify(message, k);
    check("openpgp_reject_wrong_key", !wrong);
  } catch (const std::exception &e) {
    check("openpgp_exception", false, e.what());
  }

  // QR: a version-5 QR of a monero: URI, in the fuzz target's input format.
  try {
    const std::string raw = slurp(dir + "/qr_monero_uri.bin");
    const int w = (unsigned char)raw[0] + 1, h = (unsigned char)raw[1] + 1;
    QImage img(w, h, QImage::Format_Grayscale8);
    for (int y = 0; y < h; ++y) std::memcpy(img.scanLine(y), raw.data() + 2 + (size_t)y * w, w);
    QrDecoder dec;
    const std::vector<std::string> out = dec.decode(img);
    check("qr_decode_monero_uri", out.size() == 1 && out[0] == "monero:4AdUndXHHZ6cfufTMvppY6JwXNouMBzSkbLYfpAV5Usx?tx_amount=1.5",
          out.empty() ? "none" : out[0]);
    QImage blank(64, 64, QImage::Format_Grayscale8);
    blank.fill(255);
    check("qr_decode_blank_none", dec.decode(blank).empty());
  } catch (const std::exception &e) {
    check("qr_exception", false, e.what());
  }

  std::printf("SELFTEST_DONE failures=%d\n", g_fail);
  return g_fail ? 1 : 0;
}
