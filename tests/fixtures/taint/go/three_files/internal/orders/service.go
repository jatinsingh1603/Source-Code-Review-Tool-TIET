package orders

import "strings"

type Store interface {
	Select(filter string) ([]string, error)
	CountCity(city string) (int, error)
}

type Service struct {
	store Store
}

func New(store Store) *Service {
	return &Service{store: store}
}

func (s *Service) Find(customer string) ([]string, error) {
	filter := "customer = '" + strings.TrimSpace(customer) + "'"
	return s.store.Select(filter)
}

func (s *Service) Count(city string) (int, error) {
	return s.store.CountCity(city)
}
