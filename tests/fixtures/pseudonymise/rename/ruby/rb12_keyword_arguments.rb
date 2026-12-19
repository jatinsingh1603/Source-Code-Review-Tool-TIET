def schedule_exam(subject_code:, exam_hall: 'main', **extra_options)
  "#{subject_code} in #{exam_hall} #{extra_options.size}"
end

schedule_exam(subject_code: 'UCS501', exam_hall: 'lt1')
