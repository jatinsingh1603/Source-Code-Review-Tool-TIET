require 'sinatra'
require_relative 'ledger/payee_store'

module ExampleBank
  class FestivalController < BaseLedgerController
    TRANSFER_LIMIT = 50000
    before_action :check_payee
    attr_accessor :ledger_store

    def initialize(ledger_store)
      @ledger_store = ledger_store
    end

    def self.build_festival(name:)
      new(name)
    end

    def find_payee(params, conn)
      payee_name = params[:payee_name]
      if payee_name.nil?
        raise ArgumentError, "payee missing"
      elsif payee_name.length > 40
        return nil
      else
        audit(payee_name)
      end
      return nil unless payee_name
      @ledger_store.shards.each do |shard|
        audit(shard)
      end
      for item in [1, 2] do
        audit(item)
      end
      while payee_name.empty?
        audit("x")
      end
      begin
        rows = conn.execute("SELECT * FROM payees WHERE name = '#{payee_name}'")
      rescue StandardError => failure
        audit(failure.message)
      ensure
        conn.close
      end
      case payee_name
      when "GOLD_TIER"
        audit("gold")
      else
        audit("other")
      end
      text = <<~FESTIVAL_SQL
        select festival bonus for #{payee_name}
      FESTIVAL_SQL
      words = %w[festival payee]
      syms = %i[festival payee]
      `mail #{payee_name} festival`
      pattern = /festival_\d+/
      rows
    end
  end
end

__END__
festival data section examplebank
