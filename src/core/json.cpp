#include "json.hpp"

#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cerrno>

#include "types.hpp"

namespace sb {

Json::Json(double v) : type_(Number) {
    char buf[64];
    snprintf(buf, sizeof buf, "%.17g", v);
    s_ = buf;
}

const std::string& Json::str() const {
    if (type_ != String) throw Error("json: expected string");
    return s_;
}

uint64_t Json::u64() const {
    if (type_ == String || type_ == Number) {
        char* end = nullptr;
        errno = 0;
        unsigned long long v = strtoull(s_.c_str(), &end, 10);
        if (!s_.empty() && *end == 0 && errno == 0 && s_[0] != '-') return v;
    }
    throw Error("json: expected unsigned integer");
}

int64_t Json::i64() const {
    if (type_ != Number) throw Error("json: expected number");
    return strtoll(s_.c_str(), nullptr, 10);
}

double Json::num() const {
    if (type_ != Number) throw Error("json: expected number");
    return strtod(s_.c_str(), nullptr);
}

bool Json::boolean() const {
    if (type_ != Bool) throw Error("json: expected bool");
    return b_;
}

const Json& Json::operator[](size_t i) const {
    if (type_ != Array || i >= arr_.size()) throw Error("json: index out of range");
    return arr_[i];
}

void Json::push_back(Json v) {
    if (type_ == Null) type_ = Array;
    if (type_ != Array) throw Error("json: not an array");
    arr_.push_back(std::move(v));
}

const Json& Json::operator[](const std::string& k) const {
    static const Json null;
    if (type_ != Object) throw Error("json: not an object");
    auto it = obj_.find(k);
    return it == obj_.end() ? null : it->second;
}

Json& Json::operator[](const std::string& k) {
    if (type_ == Null) type_ = Object;
    if (type_ != Object) throw Error("json: not an object");
    return obj_[k];
}

namespace {
struct Parser {
    const std::string& s;
    size_t i = 0;
    void ws() { while (i < s.size() && isspace((unsigned char)s[i])) i++; }
    [[noreturn]] void fail() { throw Error("json: parse error at offset " + std::to_string(i)); }
    char peek() { ws(); if (i >= s.size()) fail(); return s[i]; }
    void expect(char c) { if (peek() != c) fail(); i++; }
    bool lit(const char* w) {
        size_t n = strlen(w);
        if (s.compare(i, n, w) == 0) { i += n; return true; }
        return false;
    }
    std::string string() {
        expect('"');
        std::string out;
        while (i < s.size() && s[i] != '"') {
            char c = s[i++];
            if (c != '\\') { out += c; continue; }
            if (i >= s.size()) fail();
            char e = s[i++];
            switch (e) {
                case 'n': out += '\n'; break;
                case 't': out += '\t'; break;
                case 'r': out += '\r'; break;
                case 'b': out += '\b'; break;
                case 'f': out += '\f'; break;
                case 'u': {
                    if (i + 4 > s.size()) fail();
                    unsigned cp = (unsigned)strtoul(s.substr(i, 4).c_str(), nullptr, 16);
                    i += 4;
                    if (cp < 0x80) out += (char)cp;
                    else if (cp < 0x800) { out += (char)(0xc0 | cp >> 6); out += (char)(0x80 | (cp & 0x3f)); }
                    else { out += (char)(0xe0 | cp >> 12); out += (char)(0x80 | ((cp >> 6) & 0x3f)); out += (char)(0x80 | (cp & 0x3f)); }
                    break;
                }
                default: out += e;
            }
        }
        if (i >= s.size()) fail();
        i++;
        return out;
    }
    Json value(int depth) {
        if (depth > 64) fail();
        char c = peek();
        if (c == '{') {
            i++;
            Json o = Json::object();
            if (peek() == '}') { i++; return o; }
            for (;;) {
                std::string k = string();
                expect(':');
                o[k] = value(depth + 1);
                if (peek() == ',') { i++; continue; }
                expect('}');
                return o;
            }
        }
        if (c == '[') {
            i++;
            Json a = Json::array();
            if (peek() == ']') { i++; return a; }
            for (;;) {
                a.push_back(value(depth + 1));
                if (peek() == ',') { i++; continue; }
                expect(']');
                return a;
            }
        }
        if (c == '"') return Json(string());
        if (lit("true")) return Json(true);
        if (lit("false")) return Json(false);
        if (lit("null")) return Json();
        size_t st = i;
        while (i < s.size() && (isdigit((unsigned char)s[i]) || strchr("+-.eE", s[i]))) i++;
        if (st == i) fail();
        return Json::number_text(s.substr(st, i - st));
    }
};
}  // namespace

Json Json::number_text(std::string t) {
    Json j;
    j.type_ = Number;
    j.s_ = std::move(t);
    return j;
}

Json Json::parse(const std::string& text) {
    Parser p{text};
    Json v = p.value(0);
    p.ws();
    if (p.i != text.size()) p.fail();
    return v;
}

static void escape(std::string& out, const std::string& s) {
    out += '"';
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char b[8];
                    snprintf(b, sizeof b, "\\u%04x", c);
                    out += b;
                } else {
                    out += (char)c;
                }
        }
    }
    out += '"';
}

void Json::dump_to(std::string& out, int indent, int depth) const {
    auto nl = [&](int d) {
        if (indent < 0) return;
        out += '\n';
        out.append((size_t)(indent * d), ' ');
    };
    switch (type_) {
        case Null: out += "null"; break;
        case Bool: out += b_ ? "true" : "false"; break;
        case Number: out += s_; break;
        case String: escape(out, s_); break;
        case Array:
            out += '[';
            for (size_t k = 0; k < arr_.size(); k++) {
                if (k) out += ',';
                nl(depth + 1);
                arr_[k].dump_to(out, indent, depth + 1);
            }
            if (!arr_.empty()) nl(depth);
            out += ']';
            break;
        case Object: {
            out += '{';
            bool first = true;
            for (auto& [k, v] : obj_) {
                if (!first) out += ',';
                first = false;
                nl(depth + 1);
                escape(out, k);
                out += indent < 0 ? ":" : ": ";
                v.dump_to(out, indent, depth + 1);
            }
            if (!obj_.empty()) nl(depth);
            out += '}';
            break;
        }
    }
}

std::string Json::dump(int indent) const {
    std::string out;
    dump_to(out, indent, 0);
    return out;
}

}  // namespace sb
