class FeeRule {
 public:
  virtual ~FeeRule() = default;
  virtual long payable(long base_fee) const { return base_fee; }
};

class MeritWaiver : public FeeRule {
 public:
  long payable(long base_fee) const override { return base_fee / 2; }
};
