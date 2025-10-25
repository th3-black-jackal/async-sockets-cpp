#include <stdint.h>
#include <stddef.h>
#include <string>
#include <cstring>

// Include your actual header
#include "basesocket.hpp"

class FuzzSocket {
public:
    static std::string ipToString(const sockaddr_in& addr) {
        char ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &(addr.sin_addr), ip, INET_ADDRSTRLEN);
        return std::string(ip);
    }
};

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) return 0;
    
    sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    memcpy(&addr.sin_addr, data, 4);
    
    try {
        std::string result = FuzzSocket::ipToString(addr);
    } catch (...) {
        // Catch exceptions to detect crashes
    }
    
    return 0;
}