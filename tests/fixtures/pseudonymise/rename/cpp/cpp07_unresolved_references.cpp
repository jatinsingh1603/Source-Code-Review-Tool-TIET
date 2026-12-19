int scholarship_amount(int merit_rank) {
  return merit_rank < 100 ? lookup_scholarship_table(merit_rank) : 0;
}
