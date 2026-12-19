class Rupees {
 public:
  explicit Rupees(long paise_amount) : paise_amount_(paise_amount) {}
  Rupees operator+(const Rupees& other) const { return Rupees(paise_amount_ + other.paise_amount_); }
  bool operator<(const Rupees& other) const { return paise_amount_ < other.paise_amount_; }
 private:
  long paise_amount_;
};
