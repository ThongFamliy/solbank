#pragma once
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace sb {

// Minimal JSON value (numbers keep their textual form so u64 values round-trip exactly).
class Json {
public:
    enum Type { Null, Bool, Number, String, Array, Object };

    Json() = default;
    Json(std::nullptr_t) {}
    Json(bool b) : type_(Bool), b_(b) {}
    Json(int v) : type_(Number), s_(std::to_string(v)) {}
    Json(unsigned v) : type_(Number), s_(std::to_string(v)) {}
    Json(long v) : type_(Number), s_(std::to_string(v)) {}
    Json(unsigned long v) : type_(Number), s_(std::to_string(v)) {}
    Json(long long v) : type_(Number), s_(std::to_string(v)) {}
    Json(unsigned long long v) : type_(Number), s_(std::to_string(v)) {}
    Json(double v);
    Json(const char* s) : type_(String), s_(s) {}
    Json(std::string s) : type_(String), s_(std::move(s)) {}
    static Json array() { Json j; j.type_ = Array; return j; }
    static Json object() { Json j; j.type_ = Object; return j; }

    static Json parse(const std::string& text);
    static Json number_text(std::string t);
    std::string dump(int indent = -1) const;

    Type type() const { return type_; }
    bool is_null() const { return type_ == Null; }
    bool is_object() const { return type_ == Object; }
    bool is_array() const { return type_ == Array; }
    bool is_string() const { return type_ == String; }
    bool is_number() const { return type_ == Number; }

    const std::string& str() const;
    uint64_t u64() const;
    int64_t i64() const;
    double num() const;
    bool boolean() const;

    // arrays
    size_t size() const { return type_ == Array ? arr_.size() : obj_.size(); }
    const Json& operator[](size_t i) const;
    void push_back(Json v);
    const std::vector<Json>& items() const { return arr_; }

    // objects
    bool has(const std::string& k) const { return obj_.count(k) > 0; }
    const Json& operator[](const std::string& k) const;
    Json& operator[](const std::string& k);
    const std::map<std::string, Json>& fields() const { return obj_; }

private:
    void dump_to(std::string& out, int indent, int depth) const;
    Type type_ = Null;
    bool b_ = false;
    std::string s_;
    std::vector<Json> arr_;
    std::map<std::string, Json> obj_;
};

}  // namespace sb
