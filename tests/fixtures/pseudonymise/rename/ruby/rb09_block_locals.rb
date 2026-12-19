def attendance_streak(daily_marks)
  longest_run = 0
  daily_marks.each_with_index do |present_today, day_index; running_count|
    running_count = present_today ? day_index : 0
    longest_run = running_count if running_count > longest_run
  end
  longest_run
end
