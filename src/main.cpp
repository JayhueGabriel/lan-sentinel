#include <iostream>
#include <chrono>
#include <iomanip>
#include <ctime>
#include <string>
#include <string_view>
#include <pcap.h>


void log_info(const std::string& message);
void log_error(const std::string& message);
void capture_packets(std::string_view iface, int duration, int readTimeout);

int main(int n = 1, char* args[] = nullptr) {

    if  (n != 4) {
        log_error("Usage: <program> <interface> <duration> <path>");
        return 1;
    }
    std::string_view iface = args[1];
    int duration = std::stoi(args[2]);
    std::string_view path = args[3];

    log_info("Application started successfully.");
    log_info("Monitoring interface " + std::string(iface) + " for " + std::to_string(duration) + " seconds.");

    capture_packets(iface, duration, 1000);
    
    return 0;
}

void log_info(const std::string& message) {
    auto now = std::chrono::system_clock::now();
    std::time_t t = std::chrono::system_clock::to_time_t(now);
    std::cout << "[INFO ";
    std::cout << std::put_time(std::localtime(&t), "%H:%M:%S");
    std:: cout << " ]: " << message << std::endl;
}

void log_error(const std::string& message) {
    auto now = std::chrono::system_clock::now();
    std::time_t t = std::chrono::system_clock::to_time_t(now);
    std::cerr << "[ERROR ";
    std::cerr << std::put_time(std::localtime(&t), "%H:%M:%S");
    std::cerr << " ]: " << message << std::endl;
}
void capture_packets(std::string_view iface, int duration, int readTimeout) {
    char errbuf[PCAP_ERRBUF_SIZE];
    std::string iface_str(iface);
    pcap_t* handle = pcap_open_live(iface_str.c_str(), BUFSIZ, 1, readTimeout, errbuf);
    if (handle == nullptr) {
        log_error("Could not open device " + std::string(iface) + ": " + std::string(errbuf));
        return;
    }
    pcap_close(handle);
    log_info("Packet capture started on interface " + std::string(iface));
}