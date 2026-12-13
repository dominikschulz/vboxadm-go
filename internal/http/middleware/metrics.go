package middleware

import (
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Metrics instruments the HTTP handler with standard Prometheus metrics.
func Metrics(next http.Handler) http.Handler {
	requestsTotal := promauto.NewCounterVec(
		prometheus.CounterOpts{
			Name: "vboxadm_http_requests_total",
			Help: "Total number of HTTP requests by status code and method.",
		},
		[]string{"code", "method"},
	)

	requestDuration := promauto.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "vboxadm_http_request_duration_seconds",
			Help:    "A histogram of request latencies.",
			Buckets: prometheus.DefBuckets, // Default buckets are a good start
		},
		[]string{"code", "method"},
	)

	// InstrumentHandlerCounter and InstrumentHandlerDuration wrap the handler to record metrics.
	// They automatically label by response code and method.
	return promhttp.InstrumentHandlerCounter(requestsTotal,
		promhttp.InstrumentHandlerDuration(requestDuration, next),
	)
}
