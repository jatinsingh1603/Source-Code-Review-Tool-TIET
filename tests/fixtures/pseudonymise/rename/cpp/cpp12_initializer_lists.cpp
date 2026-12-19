class ExamHall {
 public:
  ExamHall(int hall_capacity, int invigilator_count)
      : hall_capacity_(hall_capacity), invigilator_count_(invigilator_count) {}
  int seats_per_invigilator() const { return hall_capacity_ / invigilator_count_; }
 private:
  int hall_capacity_;
  int invigilator_count_;
};
