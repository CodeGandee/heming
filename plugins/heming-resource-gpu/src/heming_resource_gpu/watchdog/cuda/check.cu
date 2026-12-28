#include <cuda_runtime.h>

#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unistd.h>

namespace {

__global__ void calculate(int* result) {
    *result = 6 * 7;
}

bool succeeded(cudaError_t result) {
    if (result == cudaSuccess) {
        return true;
    }
    std::fprintf(stderr, "CUDA check failed: %s\n", cudaGetErrorString(result));
    return false;
}

void expire(int) {
    _Exit(124);
}

void format_uuid(const cudaUUID_t& uuid, char (&output)[41]) {
    std::size_t cursor = 4;
    std::memcpy(output, "GPU-", cursor);
    for (std::size_t index = 0; index < sizeof(uuid.bytes); ++index) {
        if (index == 4 || index == 6 || index == 8 || index == 10) {
            output[cursor++] = '-';
        }
        std::snprintf(output + cursor, 3, "%02x",
                      static_cast<unsigned char>(uuid.bytes[index]));
        cursor += 2;
    }
}

}  // namespace

/**
 * @brief Verify one visible CUDA device and reset this process's context.
 * @param argc Argument count, including the executable name.
 * @param argv Expected physical UUID and maximum runtime in whole seconds.
 * @return Zero on verified calculation and context reset, or a failure status.
 */
int main(int argc, char** argv) {
    if (argc != 3) {
        return 2;
    }
    char* rest = nullptr;
    const long timeout = std::strtol(argv[2], &rest, 10);
    if (rest == argv[2] || *rest || timeout < 1 || timeout > 3600) {
        return 2;
    }
    std::signal(SIGALRM, expire);
    alarm(static_cast<unsigned int>(timeout));

    int count = 0;
    cudaDeviceProp properties{};
    if (!succeeded(cudaGetDeviceCount(&count)) || count != 1 ||
        !succeeded(cudaGetDeviceProperties(&properties, 0))) {
        return 3;
    }
    char actual[41];
    format_uuid(properties.uuid, actual);
    if (std::strcmp(argv[1], actual) != 0) {
        return 3;
    }

    int* device_result = nullptr;
    if (!succeeded(cudaSetDevice(0)) ||
        !succeeded(cudaMalloc(&device_result, sizeof(int)))) {
        return 4;
    }
    calculate<<<1, 1>>>(device_result);
    int result = 0;
    const bool valid =
        succeeded(cudaGetLastError()) &&
        succeeded(cudaDeviceSynchronize()) &&
        succeeded(cudaMemcpy(&result, device_result, sizeof(int),
                             cudaMemcpyDeviceToHost)) &&
        result == 42;
    const bool reset = succeeded(cudaDeviceReset());
    if (!valid || !reset) {
        return 5;
    }
    std::printf("heming-watchdog-cuda-check %s 42 reset\n", actual);
    return 0;
}
