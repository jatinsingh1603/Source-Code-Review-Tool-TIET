#include <vector>

using SemesterMarks = std::vector<int>;

int best_mark(const SemesterMarks& mark_sheet) {
  int highest_mark = 0;
  for (int entry : mark_sheet) highest_mark = entry > highest_mark ? entry : highest_mark;
  return highest_mark;
}
