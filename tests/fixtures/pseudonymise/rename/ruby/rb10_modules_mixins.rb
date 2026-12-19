module Auditable
  def audit_trail
    @audit_trail ||= []
  end

  def record_change(change_note)
    audit_trail << change_note
  end
end

class TranscriptRequest
  include Auditable
end
