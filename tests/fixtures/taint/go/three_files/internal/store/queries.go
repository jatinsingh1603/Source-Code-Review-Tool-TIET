package store

func (s *SQLStore) Select(filter string) ([]string, error) {
	rows, err := s.db.Query("SELECT id FROM orders WHERE " + filter) // taint: http_param.sql
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return nil, nil
}

func (s *SQLStore) CountCity(city string) (int, error) {
	var n int
	err := s.db.QueryRow("SELECT count(*) FROM orders WHERE city = $1", city).Scan(&n)
	return n, err
}
