namespace thapar {
namespace hostel {
int warden_extension(int block_number) { return 1000 + block_number; }
}  // namespace hostel
}  // namespace thapar

int main_desk() { return thapar::hostel::warden_extension(3); }
