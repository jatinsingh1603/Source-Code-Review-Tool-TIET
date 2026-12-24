package store

import "database/sql"

type SQLStore struct {
	db *sql.DB
}

func Open(name string) *SQLStore {
	db, _ := sql.Open("postgres", name)
	return &SQLStore{db: db}
}
