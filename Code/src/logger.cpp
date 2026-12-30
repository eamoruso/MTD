#include "logger.h"

#include <chrono>
#include <ctime>
#include <iostream>

namespace polymorph
{

    namespace
    {

        std::string timestamp()
        {
            auto now = std::chrono::system_clock::now();
            std::time_t t = std::chrono::system_clock::to_time_t(now);
            char buf[32];
            std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", std::localtime(&t));
            return buf;
        }

        void emit(const char *tag, const std::string &msg)
        {
            std::cout << "[" << timestamp() << "] " << tag << " " << msg << std::endl;
        }

    } // namespace

    void log(const std::string &msg) { emit("[INFO] ", msg); }
    void warn(const std::string &msg) { emit("[WARN] ", msg); }
    void error(const std::string &msg) { emit("[ERROR]", msg); }

} // namespace polymorph