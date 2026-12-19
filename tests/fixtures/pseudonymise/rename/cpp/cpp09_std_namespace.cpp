#include <map>
#include <string>

std::string hostel_for(const std::map<std::string, std::string>& hostel_allotments, const std::string& roll_number) {
  auto found_entry = hostel_allotments.find(roll_number);
  return found_entry == hostel_allotments.end() ? std::string("none") : found_entry->second;
}
