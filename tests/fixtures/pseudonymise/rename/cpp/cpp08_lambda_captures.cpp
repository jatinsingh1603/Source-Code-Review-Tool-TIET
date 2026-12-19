#include <vector>

int count_toppers(const std::vector<int>& semester_scores, int cutoff_score) {
  int topper_count = 0;
  auto record_topper = [&topper_count, cutoff_score](int score) {
    if (score >= cutoff_score) ++topper_count;
  };
  for (int score : semester_scores) record_topper(score);
  return topper_count;
}
