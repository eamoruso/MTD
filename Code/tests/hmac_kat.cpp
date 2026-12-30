// Known-answer tests for HMAC-SHA256 (RFC 4231 cases 1, 2 and 6).
#include "../src/secure.h"

#include <iostream>

static int failures = 0;

static void check(int n, const std::string &key, const std::string &msg, const std::string &want)
{
    std::string got = polymorph::hmac_sha256_hex(reinterpret_cast<const uint8_t *>(key.data()), key.size(), msg);
    bool ok = got == want;
    failures += !ok;
    std::cout << "RFC 4231 case " << n << ": " << (ok ? "PASS" : "FAIL got " + got) << "\n";
}

int main()
{
    check(1, std::string(20, '\x0b'), "Hi There",
          "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
    check(2, "Jefe", "what do ya want for nothing?",
          "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    check(6, std::string(131, '\xaa'), "Test Using Larger Than Block-Size Key - Hash Key First",
          "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
    return failures;
}
