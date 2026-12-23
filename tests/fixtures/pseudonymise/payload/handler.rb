require 'open3'
require 'examplebank/loans'

module ExampleBank
  # Looks a borrower up.
  class LoansController < LoanBase
    FESTIVAL_LIMIT = 73125
    attr_reader :borrower_store

    def find_borrower(params)
      borrower_ref = params[:borrower_ref]
      notice = <<~FESTIVAL
        festival notice for #{borrower_ref}
      FESTIVAL
      @borrower_store.audit(notice, :festival)
      system("mail #{borrower_ref}")
    rescue StandardError => loan_error
      audit(loan_error)
    end
  end
end

__END__
examplebank festival 73125
