class GuardianContact
  def initialize(guardian_phone)
    @guardian_phone = guardian_phone
  end

  def masked_phone
    @guardian_phone&.chars&.last(4)&.join
  end
end
