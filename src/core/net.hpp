#pragma once
#include <atomic>
#include <condition_variable>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "types.hpp"

namespace sb {

enum class MsgType : uint8_t { Transaction = 1, Block = 2, Vote = 3, RepairRequest = 4 };

std::pair<std::string, uint16_t> split_host_port(const std::string& addr);

// Peer-to-peer transport: length-prefixed frames over persistent TCP connections.
// Each outgoing peer has its own sender thread + bounded queue; each inbound connection a reader.
class Network {
public:
    using Handler = std::function<void(MsgType, Bytes)>;
    Network(uint16_t listen_port, std::vector<std::string> peer_addrs, size_t self_index, Handler handler);
    ~Network();
    void start();
    void stop();
    void broadcast(MsgType t, const Bytes& payload);
    void send_to(size_t peer, MsgType t, const Bytes& payload);

private:
    struct Peer {
        std::string addr;
        std::mutex mu;
        std::condition_variable cv;
        std::deque<Bytes> queue;
        int fd = -1;
        std::thread thread;
    };
    void accept_loop();
    void read_loop(int fd);
    void send_loop(Peer& p);

    uint16_t port_;
    size_t self_;
    Handler handler_;
    std::vector<std::unique_ptr<Peer>> peers_;
    std::atomic<bool> running_{false};
    int listen_fd_ = -1;
    std::thread accept_thread_;
    std::mutex conns_mu_;
    std::vector<int> conn_fds_;
    std::vector<std::thread> conn_threads_;
};

// Minimal HTTP/1.1 server for JSON-RPC (POST /) — one thread per connection.
class HttpServer {
public:
    using Handler = std::function<std::string(const std::string& method, const std::string& path, const std::string& body)>;
    HttpServer(uint16_t port, Handler h) : port_(port), handler_(std::move(h)) {}
    ~HttpServer();
    void start();
    void stop();

private:
    void serve(int fd);
    uint16_t port_;
    Handler handler_;
    std::atomic<bool> running_{false};
    int listen_fd_ = -1;
    std::thread thread_;
    std::mutex mu_;
    std::vector<int> fds_;
    std::vector<std::thread> workers_;
};

std::string http_post(const std::string& host, uint16_t port, const std::string& body, int timeout_ms = 10000);

}  // namespace sb
