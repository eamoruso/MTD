#pragma once

#include "secure.h"

#include <string>
#include <vector>

namespace polymorph
{

    // One entry in the mutation-lineage log. On disk:
    //   generation|timestamp|strategy|sha256|path|hmac
    // where hmac = HMAC-SHA256(run key, everything before the last '|').
    struct LineageRecord
    {
        int generation = 0;
        std::string timestamp;
        std::string strategy;
        std::string sha256;
        std::string path;
        std::string hmac;
    };

    struct LineageFile
    {
        std::vector<LineageRecord> records;       // accepted, in file order
        std::vector<std::string> rejected;        // raw text of refused lines
        std::vector<std::string> rejected_reason; // "line N: ..." per refusal
    };

    std::string lineage_path(const std::string &dir);

    void sign_record(LineageRecord &rec, const RunKey &key);

    // Read lineage.log. With a key, only records with a valid HMAC are
    // accepted. With nullptr, well-formed records are accepted unverified:
    // only one-shot --mutate-once uses that, for numbering and pruning, and
    // nothing is ever launched on the strength of such a record.
    LineageFile load_lineage(const std::string &dir, const RunKey *key);

    std::string serialize_lineage(const std::vector<LineageRecord> &records);

    // Append refused lines to lineage.rejected.log (size-capped) as evidence.
    void keep_rejected(const std::string &dir, const std::vector<std::string> &lines);

} // namespace polymorph
