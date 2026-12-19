def notice_board(student_name, pending_amount)
  <<~NOTICE
    Dear #{student_name},
    Please clear #{pending_amount} before the exam.
  NOTICE
end
