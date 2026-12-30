#include "lineage.h"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>

namespace polymorph
{

    namespace
    {

        const char *kLineageFileName = "lineage.log";
        const char *kRejectedFileName = "lineage.rejected.log";
        constexpr uintmax_t kMaxRejectedBytes = 1024 * 1024;

        std::string signed_part(const LineageRecord &r)
        {
            return std::to_string(r.generation) + '|' + r.timestamp + '|' + r.strategy + '|' +
                   r.sha256 + '|' + r.path;
        }

        bool parse_line(const std::string &line, LineageRecord &rec)
        {
            std::vector<std::string> f;
            std::stringstream ss(line);
            std::string part;
            while (std::getline(ss, part, '|'))
                f.push_back(part);
            // Five fields = a log written before records were authenticated.
            if (f.size() != 5 && f.size() != 6)
                return false;
            rec.generation = std::atoi(f[0].c_str());
            if (rec.generation < 1 || rec.generation > 1000000000)
                return false;
            rec.timestamp = f[1];
            rec.strategy = f[2];
            rec.sha256 = f[3];
            rec.path = f[4];
            rec.hmac = f.size() == 6 ? f[5] : "";
            return true;
        }

    } // namespace

    std::string lineage_path(const std::string &dir)
    {
        return (std::filesystem::path(dir) / kLineageFileName).string();
    }

    void sign_record(LineageRecord &rec, const RunKey &key)
    {
        rec.hmac = hmac_sha256_hex(key.data(), key.size(), signed_part(rec));
    }

    LineageFile load_lineage(const std::string &dir, const RunKey *key)
    {
        LineageFile out;
        std::ifstream in(lineage_path(dir));
        std::string line;
        for (int n = 1; std::getline(in, line); n++)
        {
            if (!line.empty() && line.back() == '\r')
                line.pop_back();
            if (line.empty())
                continue;

            LineageRecord rec;
            std::string why;
            if (!parse_line(line, rec))
                why = "malformed record";
            else if (key != nullptr &&
                     !equal_constant_time(
                         rec.hmac, hmac_sha256_hex(key->data(), key->size(), signed_part(rec))))
                why = rec.hmac.empty() ? "no HMAC" : "bad HMAC";

            if (why.empty())
            {
                out.records.push_back(rec);
            }
            else
            {
                out.rejected.push_back(line);
                out.rejected_reason.push_back("line " + std::to_string(n) + ": " + why);
            }
        }
        return out;
    }

    std::string serialize_lineage(const std::vector<LineageRecord> &records)
    {
        std::string out;
        for (const LineageRecord &r : records)
        {
            out += signed_part(r);
            if (!r.hmac.empty())
                out += '|' + r.hmac;
            out += '\n';
        }
        return out;
    }

    void keep_rejected(const std::string &dir, const std::vector<std::string> &lines)
    {
        std::string path = (std::filesystem::path(dir) / kRejectedFileName).string();
        std::error_code ec;
        uintmax_t size = std::filesystem::file_size(path, ec);
        if (!ec && size > kMaxRejectedBytes)
            return;
        std::ofstream out(path, std::ios::app);
        for (const std::string &l : lines)
            out << l << '\n';
    }

} // namespace polymorph
