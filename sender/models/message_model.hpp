#ifndef SENDER_MESSAGE_MODEL_HPP
#define SENDER_MESSAGE_MODEL_HPP

#include <cstdint>
#include <string>

enum class SendStatus {
    NotSent,
    Sending,
    SentToTcp,
    ConnectionFailed,
    AcceptedByReceiver,
    RejectedByReceiver,
    AwaitingReceipt
};

struct MessageRecord {
    std::string id;
    std::string machine_id;
    std::string command;
    std::string timestamp_utc;
    uint64_t sequence{};
    std::string rsa_fingerprint;
    std::string ggh_fingerprint;
    size_t rsa_signature_size{};
    size_t ggh_signature_size{};
    SendStatus status{SendStatus::NotSent};
    bool is_outgoing{true};
    std::string receiver_response;
};

inline const char* sendStatusName(SendStatus status) {
    switch (status) {
        case SendStatus::Sending: return "Sending";
        case SendStatus::SentToTcp: return "SentToTcp";
        case SendStatus::ConnectionFailed: return "ConnectionFailed";
        case SendStatus::AcceptedByReceiver: return "AcceptedByReceiver";
        case SendStatus::RejectedByReceiver: return "RejectedByReceiver";
        case SendStatus::AwaitingReceipt: return "AwaitingReceipt";
        default: return "NotSent";
    }
}

#endif
