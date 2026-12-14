#include "core/Harness.hpp"

#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sstream>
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

    // Read the child's stdout to the end, then its stderr. Our target programs
    // print only a few short telemetry lines, so reading one pipe fully before
    // the other is safe and keeps this code easy to follow.
    result.stdout_text = read_fd_all(stdout_pipe[0]);
    result.stderr_text = read_fd_all(stderr_pipe[0]);
    ::close(stdout_pipe[0]);
    ::close(stderr_pipe[0]);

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

}  // namespace stackflow
