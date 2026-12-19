module Campus
  class Library
    MAXIMUM_LOANS = 4

    def remaining(current_loans)
      MAXIMUM_LOANS - current_loans
    end
  end
end

Campus::Library.new.remaining(1)
