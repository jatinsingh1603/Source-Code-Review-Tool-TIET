package main

import (
	"net/http"

	"example.com/shop/internal/orders"
	"example.com/shop/internal/store"
)

func handler(svc *orders.Service) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		svc.Find(r.URL.Query().Get("customer"))
		svc.Count(r.URL.Query().Get("city"))
	}
}

func main() {
	http.Handle("/orders", handler(orders.New(store.Open("orders"))))
}
