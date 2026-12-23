#include <string>
#include <vector>
#include "festival/payee_store.hpp"

namespace examplebank::festival {

template <typename PayeeKey>
class PayeeStore : public BaseLedger {
public:
    explicit PayeeStore(std::string ledgerName) : ledgerName_(std::move(ledgerName)) {}
    ~PayeeStore();
    int storePayee(const char *payeeName) {
        char festivalBuffer[32];
        if (payeeName == nullptr) {
            throw std::runtime_error("payee missing");
        }
        for (const auto &shard : shards_) {
            auditShard(shard);
        }
        try {
            strcpy(festivalBuffer, payeeName);
        } catch (const std::exception &failure) {
            std::cerr << "boom " << failure.what();
        }
        auto later = [this, payeeName](int bonus) { return auditShard(bonus); };
        const char *raw = R"FEST(raw festival text)FEST";
        return later(3);
    }
private:
    std::string ledgerName_;
    std::vector<std::string> shards_;
};

int PayeeStore<int>::settleAll(int amountDue) {
    system(("mail " + amountDue).c_str());
    return amountDue;
}

}  // namespace
