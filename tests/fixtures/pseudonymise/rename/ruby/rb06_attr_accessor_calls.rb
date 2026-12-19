class FeeReceipt
  attr_accessor :paid_amount

  def initialize(paid_amount)
    @paid_amount = paid_amount
  end

  def doubled
    self.paid_amount * 2 + paid_amount
  end
end
