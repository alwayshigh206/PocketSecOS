#pragma once

#include <FS.h>

struct CtExportResult {
    size_t records = 0;
    bool complete = false;
    bool writeFailed = false;
};

void saveCtArchive(const String& domain);
CtExportResult downloadCtArchive(const String& domain, const char* key, File& archive, File& page);
