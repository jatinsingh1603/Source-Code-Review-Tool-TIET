class ApplicationCounter
  @@submitted_forms = 0

  def self.increment
    @@submitted_forms += 1
  end

  def self.total_forms
    @@submitted_forms
  end
end
