#include "tools.h"

#include <array>
#include <cctype>
#include <memory>
#include <new>

namespace {
struct Variable {
    String name;
    String value;
};

bool expand(const String& line, const std::array<Variable, 8>& variables, String& result) {
    for (size_t i = 0; i < line.length(); ++i) {
        if (line[i] == '$' && i + 1 < line.length() && line[i + 1] == '{') {
            int end = line.indexOf('}', i + 2);
            if (end < 0) return false;
            const auto key = line.substring(i + 2, end);
            bool found = false;
            for (const auto& var : variables) {
                if (var.name.isEmpty() || var.name != key) continue;
                result += var.value;
                found = true;
                break;
            }
            if (!found) return false;
            i = end;
        } else result += line[i];
        if (result.length() > 240) return false;
    }
    return true;
}

bool assign(String args, std::array<Variable, 8>& variables) {
    int split = args.indexOf(' ');
    if (split <= 0 || split > 16) return false;
    auto key = args.substring(0, split);
    for (size_t i = 0; i < key.length(); ++i) {
        const unsigned char c = key[i];
        if (!isalnum(c) && c != '_') return false;
    }
    for (auto& var : variables) {
        if (!var.name.isEmpty() && var.name != key) continue;
        var.name = key;
        var.value = args.substring(split + 1);
        return true;
    }
    return false;
}

bool allowed(const String& name) {
    return name == "echo" || name == "sysinfo" || name == "battery" || name == "imu" ||
           name == "sht" || name == "lux" || name == "ina" || name == "sd" ||
           name == "ls" || name == "cat";
}

bool instruction(String line, std::array<Variable, 8>& variables, unsigned& steps) {
    if (line.isEmpty() || line[0] == '#') return true;
    String expanded;
    if (!expand(line, variables, expanded)) return false;
    int split = expanded.indexOf(' ');
    String command = expanded.substring(0, split);
    String args = split < 0 ? String() : expanded.substring(split + 1);
    args.trim();
    if (command == "set") return steps++ < 64 && assign(args, variables);

    unsigned times = 1;
    if (command == "repeat") {
        split = args.indexOf(' ');
        if (split != 1 || args[0] < '1' || args[0] > '5') return false;
        times = args[0] - '0';
        args.remove(0, split + 1);
        args.trim();
        command = args.substring(0, args.indexOf(' '));
        expanded = args;
    }
    if (!allowed(command) || steps + times > 64) return false;
    steps += times;
    while (times--) {
        if (command == "echo") {
            int space = expanded.indexOf(' ');
            output(space < 0 ? String() : expanded.substring(space + 1));
        } else executeLocalCommand(expanded);
    }
    return true;
}
}

void runScript(const String& path) {
    if (path.isEmpty()) { output("Usage: run <script path>"); return; }
    constexpr size_t capacity = 4097;
    std::unique_ptr<char[]> source(new (std::nothrow) char[capacity]);
    String file = path.startsWith("/") ? path : "/" + path;
    if (!source || !readCardText(file.c_str(), source.get(), capacity)) {
        output("Cannot read script. Limit: 4096 B.");
        return;
    }
    std::array<Variable, 8> variables;
    unsigned steps = 0;
    unsigned number = 1;
    char* line = source.get();
    while (*line) {
        char* next = strchr(line, '\n');
        if (next) *next++ = '\0';
        String value(line);
        value.trim();
        if (value.length() > 240 || !instruction(value, variables, steps)) {
            output(String("Script error on line ") + number);
            return;
        }
        if (!next) break;
        line = next;
        ++number;
    }
    output(String("Script done. Steps: ") + steps);
}
