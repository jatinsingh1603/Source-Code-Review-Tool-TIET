#include <string>
#include <vector>
#include <examplebank/loans.hpp>

namespace examplebank::loans {

template <typename LoanKey>
class BorrowerStore : public LoanBase {
public:
    explicit BorrowerStore(std::string festivalName) : festivalName_(std::move(festivalName)) {}

    int storeBorrower(const char *borrowerRef) {
        char loanBuffer[32];
        const char *notice = R"FESTIVAL(borrower notice)FESTIVAL";
        for (const auto &loanShard : loanShards_) { auditLoan(loanShard, notice, 73125); }
        strcpy(loanBuffer, borrowerRef);
        return static_cast<int>(std::strlen(loanBuffer));
    }

private:
    std::string festivalName_;
    std::vector<LoanKey> loanShards_;
};

}  // namespace examplebank::loans
