#include "core/Harness.hpp"

#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <sstream>
#include <poll.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <unordered_map>

using namespace std;

namespace stackflow {

namespace {

string read_fd_all(int fd) {
    string out;
    char buf[1024];
    while (true) {
        const ssize_t bytes_read = ::read(fd, buf, sizeof(buf));
        if (bytes_read > 0) {
            out.append(buf, static_cast<size_t>(bytes_read));
        } else if (bytes_read == 0) {
            break;
        } else if (errno != EINTR) {
            break;
        }
    }
    return out;
}

unordered_map<string, string> parse_kv_lines(const string& text) {
    unordered_map<string, string> kv;
    istringstream iss(text);
    string line;
    while (getline(iss, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        const size_t eq_pos = line.find('=');
        if (eq_pos != string::npos) {
            kv[line.substr(0, eq_pos)] = line.substr(eq_pos + 1);
        }
    }
    return kv;
}

uintptr_t parse_hex_uintptr(const string& s) {
    if (s.empty()) {
        return 0;
    }
    try {
        return static_cast<uintptr_t>(stoull(s, nullptr, 16));
    } catch (...) {
        return 0;
    }
}

uint32_t parse_hex_u32(const string& s) {
    if (s.empty()) {
        return 0;
    }
    try {
        return static_cast<uint32_t>(stoul(s, nullptr, 16));
    } catch (...) {
        return 0;
    }
}

size_t parse_decimal_size(const string& s) {
    if (s.empty()) {
        return 0;
    }
    try {
        return static_cast<size_t>(stoull(s, nullptr, 10));
    } catch (...) {
        return 0;
    }
}

vector<uint8_t> parse_hex_bytes(const string& hex_str) {
    vector<uint8_t> bytes;
    if (hex_str.size() % 2 != 0) {
        return bytes;
    }
    bytes.reserve(hex_str.size() / 2);
    for (size_t i = 0; i < hex_str.size(); i += 2) {
        const string pair_str = hex_str.substr(i, 2);
        try {
            bytes.push_back(static_cast<uint8_t>(stoul(pair_str, nullptr, 16)));
        } catch (...) {
            bytes.clear();
            return bytes;
        }
    }
    return bytes;
}

}  // namespace

// Executes a target ELF inside an isolated child process via fork/pipe/execv/waitpid.
ProcessResult Harness::run_binary(const string& binary_path,
                                  const vector<string>& args) {
    ProcessResult result;

    int stdout_pipe[2] = {-1, -1};
    int stderr_pipe[2] = {-1, -1};
    if (::pipe(stdout_pipe) != 0) {
        result.stderr_text = "Failed to create stdout pipe";
        return result;
    }
    if (::pipe(stderr_pipe) != 0) {
        ::close(stdout_pipe[0]);
        ::close(stdout_pipe[1]);
        result.stderr_text = "Failed to create stderr pipe";
        return result;
    }

    const pid_t pid = ::fork();
    if (pid < 0) {
        ::close(stdout_pipe[0]);
        ::close(stdout_pipe[1]);
        ::close(stderr_pipe[0]);
        ::close(stderr_pipe[1]);
        result.stderr_text = "fork() failed";
        return result;
    }

    if (pid == 0) {
        // Child process: redirect stdout/stderr to pipes and replace image with target ELF.
        ::close(stdout_pipe[0]);
        ::close(stderr_pipe[0]);
        ::dup2(stdout_pipe[1], STDOUT_FILENO);
        ::dup2(stderr_pipe[1], STDERR_FILENO);
        ::close(stdout_pipe[1]);
        ::close(stderr_pipe[1]);

        vector<char*> argv;
        argv.reserve(args.size() + 2);
        argv.push_back(const_cast<char*>(binary_path.c_str()));
        for (size_t i = 0; i < args.size(); ++i) {
            argv.push_back(const_cast<char*>(args[i].c_str()));
        }
        argv.push_back(nullptr);

        ::execv(binary_path.c_str(), argv.data());
        const char* err_msg = "execv() failed\n";
        const ssize_t ignored = ::write(STDERR_FILENO, err_msg, strlen(err_msg));
        (void)ignored;
        ::_exit(127);
    }

    // Parent process: close write ends, read child output, and collect exit/signal status.
    ::close(stdout_pipe[1]);
    ::close(stderr_pipe[1]);

    result.launched = true;

    // Drain both pipes concurrently with poll() to prevent deadlock if either
    // pipe buffer (~64 KB) fills before the child exits.
    {
        struct pollfd fds[2] = {
            {stdout_pipe[0], POLLIN, 0},
            {stderr_pipe[0], POLLIN, 0}
        };
        while (fds[0].fd != -1 || fds[1].fd != -1) {
            const int ready = ::poll(fds, 2, -1);
            if (ready < 0) {
                if (errno == EINTR) { continue; }
                break;
            }
            for (int i = 0; i < 2; ++i) {
                if (fds[i].fd == -1) { continue; }
                if (!(fds[i].revents & (POLLIN | POLLHUP | POLLERR))) { continue; }
                char buf[4096];
                const ssize_t n = ::read(fds[i].fd, buf, sizeof(buf));
                if (n > 0) {
                    (i == 0 ? result.stdout_text : result.stderr_text)
                        .append(buf, static_cast<size_t>(n));
                } else {
                    ::close(fds[i].fd);
                    fds[i].fd = -1;
                }
            }
        }
    }

    int wait_status = 0;
    while (::waitpid(pid, &wait_status, 0) < 0) {
        if (errno != EINTR) {
            break;
        }
    }

    if (WIFEXITED(wait_status)) {
        result.exit_code = WEXITSTATUS(wait_status);
        result.crash_signal = 0;
    } else if (WIFSIGNALED(wait_status)) {
        result.exit_code = 128 + WTERMSIG(wait_status);
        result.crash_signal = WTERMSIG(wait_status);
    }

    return result;
}

FrameSnapshot Harness::execute_stack_test(const string& binary_path,
                                          const string& target_name,
                                          const TestPayload& payload) {
    FrameSnapshot snap;
    snap.test_id = payload.id;
    snap.target_name = target_name;
    snap.input_length = payload.data.size();

    const ProcessResult proc = run_binary(binary_path, {payload.data});
    snap.exit_code = proc.exit_code;
    snap.crash_signal = proc.crash_signal;

    const unordered_map<string, string> kv = parse_kv_lines(proc.stdout_text);
    if (kv.count("ADDR_BUFFER")) {
        snap.buffer_addr = parse_hex_uintptr(kv.at("ADDR_BUFFER"));
    }
    if (kv.count("ADDR_FLAG")) {
        snap.flag_addr = parse_hex_uintptr(kv.at("ADDR_FLAG"));
    }
    if (kv.count("ADDR_CANARY")) {
        snap.canary_addr = parse_hex_uintptr(kv.at("ADDR_CANARY"));
    }
    if (kv.count("VAL_FLAG")) {
        snap.auth_flag_val = parse_hex_u32(kv.at("VAL_FLAG"));
    }
    if (kv.count("VAL_CANARY")) {
        snap.canary_val = parse_hex_u32(kv.at("VAL_CANARY"));
    }
    if (kv.count("INPUT_LEN")) {
        snap.input_length = parse_decimal_size(kv.at("INPUT_LEN"));
    }
    if (kv.count("RAW_BYTES")) {
        snap.raw_frame_bytes = parse_hex_bytes(kv.at("RAW_BYTES"));
    }
    if (kv.count("STATUS")) {
        snap.status = kv.at("STATUS");
    }

    if (snap.crash_signal != 0) {
        if (snap.status.empty()) {
            snap.status = "CRASHED_SIGNAL";
        } else {
            snap.status += "+SIGNAL";
        }
    } else if (snap.status.empty()) {
        snap.status = proc.launched ? "NO_TELEMETRY" : "EXEC_FAILED";
    }

    return snap;
}

Ret2WinProbe Harness::probe_ret2win(const string& binary_path) {
    Ret2WinProbe probe;
    const ProcessResult proc = run_binary(binary_path, {"--probe"});
    if (!proc.launched || proc.exit_code != 0) {
        return probe;
    }

    const unordered_map<string, string> kv = parse_kv_lines(proc.stdout_text);
    if (kv.count("MAIN_ADDR")) {
        probe.main_addr = parse_hex_uintptr(kv.at("MAIN_ADDR"));
    }
    if (kv.count("PROC_ADDR")) {
        probe.proc_addr = parse_hex_uintptr(kv.at("PROC_ADDR"));
    }
    if (kv.count("FRAME_RBP")) {
        probe.frame_rbp = parse_hex_uintptr(kv.at("FRAME_RBP"));
    }
    if (kv.count("BUF_ADDR")) {
        probe.buf_addr = parse_hex_uintptr(kv.at("BUF_ADDR"));
    }
    if (kv.count("ORIG_RIP")) {
        probe.orig_rip = parse_hex_uintptr(kv.at("ORIG_RIP"));
    }
    if (kv.count("TARGET_ADDR")) {
        probe.target_addr = parse_hex_uintptr(kv.at("TARGET_ADDR"));
    }
    if (kv.count("RIP_OFFSET")) {
        probe.rip_offset = parse_decimal_size(kv.at("RIP_OFFSET"));
    }
    probe.success = (kv.count("EVENT") && kv.at("EVENT") == "PROBE_COMPLETE" &&
                     probe.target_addr != 0 && probe.rip_offset > 0);
    return probe;
}

Ret2WinResult Harness::run_ret2win_payload(const string& binary_path,
                                           const string& hex_payload) {
    Ret2WinResult res;
    res.input_length = hex_payload.size() / 2;

    const ProcessResult proc = run_binary(binary_path, {"--hex", hex_payload});
    res.exit_code = proc.exit_code;
    res.crash_signal = proc.crash_signal;
    res.raw_output = proc.stdout_text;

    const unordered_map<string, string> kv = parse_kv_lines(proc.stdout_text);
    if (kv.count("INPUT_LEN")) {
        res.input_length = parse_decimal_size(kv.at("INPUT_LEN"));
    }
    if (kv.count("EVENT")) {
        const string& ev = kv.at("EVENT");
        if (ev == "HIJACKED_TO_PRIVILEGED_TARGET") {
            res.hijacked = true;
        } else if (ev == "RETURNED_NORMALLY") {
            res.returned_normally = true;
        }
    }
    return res;
}

// Packs rip_offset padding bytes followed by Little-Endian 8-byte target_addr.
string Harness::build_ret2win_hex_payload(size_t rip_offset,
                                          uintptr_t target_addr,
                                          uint8_t pad_byte) {
    ostringstream oss;
    oss << hex << setfill('0');
    for (size_t i = 0; i < rip_offset; ++i) {
        oss << setw(2) << static_cast<unsigned>(pad_byte);
    }
    for (size_t i = 0; i < sizeof(uintptr_t); ++i) {
        const unsigned byte_val =
            static_cast<unsigned>((target_addr >> (i * 8U)) & 0xFFU);
        oss << setw(2) << byte_val;
    }
    return oss.str();
}

}  // namespace stackflow
