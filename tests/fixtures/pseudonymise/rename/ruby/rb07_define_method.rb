class HostelRules
  %i[curfew_hour visitor_limit].each_with_index do |rule_name, position|
    define_method(rule_name) { position }
  end

  define_method(:mess_timing) { 'eight' }

  def summary
    mess_timing
  end
end
