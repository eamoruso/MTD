#pragma once

#include <string>

// Tiny timestamped console logger shared by all modules.
namespace polymorph
{

    void log(const std::string &msg);
    void warn(const std::string &msg);
    void error(const std::string &msg);

} // namespace polymorph