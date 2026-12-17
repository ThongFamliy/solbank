#include "net.hpp"

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>
#include <unistd.h>

#include <chrono>
#include <cstring>

namespace sb {

static constexpr uint32_t MAX_FRAME = 64u << 20;
static constexpr size_t MAX_QUEUE = 20000;

std::pair<std::string, uint16_t> split_host_port(const std::string& addr) {
    auto pos = addr.rfind(':');
    if (pos == std::string::npos) throw Error("expected host:port, got " + addr);
    return {addr.substr(0, pos), (uint16_t)std::stoi(addr.substr(pos + 1))};
}

static bool write_all(int fd, const uint8_t* p, size_t n) {
    while (n) {
        ssize_t w = ::send(fd, p, n, MSG_NOSIGNAL);
        if (w <= 0) {
            if (w < 0 && errno == EINTR) continue;
            return false;
        }
        p += w;
        n -= (size_t)w;
    }
    return true;
}

static bool read_all(int fd, uint8_t* p, size_t n) {
    while (n) {
        ssize_t r = ::recv(fd, p, n, 0);
        if (r <= 0) {
            if (r < 0 && errno == EINTR) continue;
            return false;
        }
        p += r;
        n -= (size_t)r;
    }
    return true;
}

static int connect_to(const std::string& host, uint16_t port, int timeout_ms) {
    addrinfo hints{}, *res = nullptr;
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host.c_str(), std::to_string(port).c_str(), &hints, &res) != 0 || !res) return -1;
    int fd = ::socket(res->ai_family, res->ai_socktype, 0);
    if (fd < 0) { freeaddrinfo(res); return -1; }
    timeval tv{timeout_ms / 1000, (timeout_ms % 1000) * 1000};
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    if (::connect(fd, res->ai_addr, res->ai_addrlen) != 0) {
        ::close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

static int listen_on(uint16_t port) {
    int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) throw Error("socket() failed");
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_ANY);
    a.sin_port = htons(port);
    if (::bind(fd, (sockaddr*)&a, sizeof a) != 0 || ::listen(fd, 128) != 0) {
        ::close(fd);
        throw Error("cannot listen on port " + std::to_string(port) + ": " + strerror(errno));
    }
    return fd;
}

// ------------------------------------------------------------------------------------ Network

Network::Network(uint16_t listen_port, std::vector<std::string> peer_addrs, size_t self_index, Handler handler)
    : port_(listen_port), self_(self_index), handler_(std::move(handler)) {
    for (auto& a : peer_addrs) {
        auto p = std::make_unique<Peer>();
        p->addr = a;
        peers_.push_back(std::move(p));
    }
}

Network::~Network() { stop(); }

void Network::start() {
    signal(SIGPIPE, SIG_IGN);
    listen_fd_ = listen_on(port_);
    running_ = true;
    accept_thread_ = std::thread([this] { accept_loop(); });
    for (size_t i = 0; i < peers_.size(); i++)
        if (i != self_) peers_[i]->thread = std::thread([this, i] { send_loop(*peers_[i]); });
}

void Network::stop() {
    if (!running_.exchange(false)) return;
    ::shutdown(listen_fd_, SHUT_RDWR);
    ::close(listen_fd_);
    if (accept_thread_.joinable()) accept_thread_.join();
    for (auto& p : peers_) {
        {
            std::lock_guard<std::mutex> g(p->mu);
            if (p->fd >= 0) ::shutdown(p->fd, SHUT_RDWR);
        }
        p->cv.notify_all();
        if (p->thread.joinable()) p->thread.join();
        if (p->fd >= 0) ::close(p->fd);
    }
    std::vector<std::thread> threads;
    {
        std::lock_guard<std::mutex> g(conns_mu_);
        for (int fd : conn_fds_) ::shutdown(fd, SHUT_RDWR);
        threads.swap(conn_threads_);
    }
    for (auto& t : threads) t.join();
}

void Network::accept_loop() {
    while (running_) {
        pollfd pfd{listen_fd_, POLLIN, 0};
        if (poll(&pfd, 1, 200) <= 0) continue;
        int fd = ::accept(listen_fd_, nullptr, nullptr);
        if (fd < 0) continue;
        std::lock_guard<std::mutex> g(conns_mu_);
        conn_fds_.push_back(fd);
        conn_threads_.emplace_back([this, fd] { read_loop(fd); });
    }
}

void Network::read_loop(int fd) {
    for (;;) {
        uint8_t hdr[5];
        if (!read_all(fd, hdr, 5)) break;
        uint32_t len;
        memcpy(&len, hdr, 4);
        if (len > MAX_FRAME) break;
        Bytes payload(len);
        if (len && !read_all(fd, payload.data(), len)) break;
        try {
            handler_((MsgType)hdr[4], std::move(payload));
        } catch (...) {
        }
    }
    std::lock_guard<std::mutex> g(conns_mu_);
    for (auto& f : conn_fds_)
        if (f == fd) f = -1;
    ::close(fd);
}

void Network::send_loop(Peer& p) {
    auto [host, port] = split_host_port(p.addr);
    while (running_) {
        Bytes frame;
        {
            std::unique_lock<std::mutex> lk(p.mu);
            p.cv.wait_for(lk, std::chrono::milliseconds(200), [&] { return !p.queue.empty() || !running_; });
            if (!running_) break;
            if (p.queue.empty()) continue;
            frame = std::move(p.queue.front());
            p.queue.pop_front();
        }
        for (int attempt = 0; attempt < 2 && running_; attempt++) {
            if (p.fd < 0) {
                int fd = connect_to(host, port, 1000);
                if (fd < 0) break;  // peer offline: drop the message
                std::lock_guard<std::mutex> g(p.mu);
                p.fd = fd;
            }
            if (write_all(p.fd, frame.data(), frame.size())) break;
            std::lock_guard<std::mutex> g(p.mu);
            ::close(p.fd);
            p.fd = -1;
        }
    }
}

void Network::send_to(size_t peer, MsgType t, const Bytes& payload) {
    if (peer >= peers_.size() || peer == self_) return;
    Bytes frame(5 + payload.size());
    uint32_t len = (uint32_t)payload.size();
    memcpy(frame.data(), &len, 4);
    frame[4] = (uint8_t)t;
    memcpy(frame.data() + 5, payload.data(), payload.size());
    Peer& p = *peers_[peer];
    {
        std::lock_guard<std::mutex> g(p.mu);
        if (p.queue.size() >= MAX_QUEUE) p.queue.pop_front();
        p.queue.push_back(std::move(frame));
    }
    p.cv.notify_one();
}

void Network::broadcast(MsgType t, const Bytes& payload) {
    for (size_t i = 0; i < peers_.size(); i++) send_to(i, t, payload);
}

// ------------------------------------------------------------------------------------ HTTP

HttpServer::~HttpServer() { stop(); }

void HttpServer::start() {
    signal(SIGPIPE, SIG_IGN);
    listen_fd_ = listen_on(port_);
    running_ = true;
    thread_ = std::thread([this] {
        while (running_) {
            pollfd pfd{listen_fd_, POLLIN, 0};
            if (poll(&pfd, 1, 200) <= 0) continue;
            int fd = ::accept(listen_fd_, nullptr, nullptr);
            if (fd < 0) continue;
            timeval tv{10, 0};
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
            std::lock_guard<std::mutex> g(mu_);
            // reap finished workers occasionally to bound memory
            fds_.push_back(fd);
            workers_.emplace_back([this, fd] { serve(fd); });
            if (workers_.size() > 256) {
                for (auto& w : workers_) w.detach();
                workers_.clear();
                fds_.clear();
            }
        }
    });
}

void HttpServer::stop() {
    if (!running_.exchange(false)) return;
    ::shutdown(listen_fd_, SHUT_RDWR);
    ::close(listen_fd_);
    if (thread_.joinable()) thread_.join();
    std::vector<std::thread> ws;
    {
        std::lock_guard<std::mutex> g(mu_);
        for (int fd : fds_) ::shutdown(fd, SHUT_RDWR);
        ws.swap(workers_);
    }
    for (auto& w : ws) w.join();
}

void HttpServer::serve(int fd) {
    std::string req;
    char buf[4096];
    size_t header_end = std::string::npos;
    while (header_end == std::string::npos) {
        ssize_t r = ::recv(fd, buf, sizeof buf, 0);
        if (r <= 0) { ::close(fd); return; }
        req.append(buf, (size_t)r);
        header_end = req.find("\r\n\r\n");
        if (req.size() > (1 << 20)) { ::close(fd); return; }
    }
    std::string head = req.substr(0, header_end);
    size_t content_length = 0;
    {
        std::string lower = head;
        for (auto& c : lower) c = (char)tolower((unsigned char)c);
        auto p = lower.find("content-length:");
        if (p != std::string::npos) content_length = std::stoul(lower.substr(p + 15));
    }
    if (content_length > (16u << 20)) { ::close(fd); return; }
    std::string body = req.substr(header_end + 4);
    while (body.size() < content_length) {
        ssize_t r = ::recv(fd, buf, sizeof buf, 0);
        if (r <= 0) { ::close(fd); return; }
        body.append(buf, (size_t)r);
    }
    auto sp1 = head.find(' ');
    auto sp2 = head.find(' ', sp1 + 1);
    std::string method = head.substr(0, sp1);
    std::string path = head.substr(sp1 + 1, sp2 - sp1 - 1);
    std::string out;
    try {
        out = handler_(method, path, body);
    } catch (const std::exception& e) {
        out = std::string("{\"error\":\"") + e.what() + "\"}";
    }
    std::string resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nAccess-Control-Allow-Origin: *\r\n"
                       "Connection: close\r\nContent-Length: " + std::to_string(out.size()) + "\r\n\r\n" + out;
    write_all(fd, (const uint8_t*)resp.data(), resp.size());
    ::close(fd);
}

std::string http_post(const std::string& host, uint16_t port, const std::string& body, int timeout_ms) {
    int fd = connect_to(host, port, timeout_ms);
    if (fd < 0) throw Error("cannot connect to " + host + ":" + std::to_string(port));
    std::string req = "POST / HTTP/1.1\r\nHost: " + host + "\r\nContent-Type: application/json\r\nConnection: close\r\n"
                      "Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body;
    if (!write_all(fd, (const uint8_t*)req.data(), req.size())) { ::close(fd); throw Error("send failed"); }
    std::string resp;
    char buf[4096];
    for (;;) {
        ssize_t r = ::recv(fd, buf, sizeof buf, 0);
        if (r <= 0) break;
        resp.append(buf, (size_t)r);
    }
    ::close(fd);
    auto p = resp.find("\r\n\r\n");
    if (p == std::string::npos) throw Error("invalid HTTP response");
    return resp.substr(p + 4);
}

}  // namespace sb
