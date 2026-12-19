template <typename Score>
Score moderated(Score raw_score) { return raw_score + 2; }

template <>
double moderated<double>(double raw_score) { return raw_score * 1.05; }
