package telemetry

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.26.0"
	"go.opentelemetry.io/otel/trace"
)

func InitOTel(ctx context.Context, serviceName, otlpEndpoint string) (func(context.Context) error, error) {
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(
		propagation.TraceContext{},
		propagation.Baggage{},
	))

	res := resource.NewWithAttributes(
		semconv.SchemaURL,
		semconv.ServiceName(serviceName),
	)

	var opts []sdktrace.TracerProviderOption
	opts = append(opts, sdktrace.WithResource(res))

	var initErr error
	if strings.TrimSpace(otlpEndpoint) != "" {
		hostPort := otlpEndpoint
		insecure := true
		if u, err := url.Parse(otlpEndpoint); err == nil && u.Host != "" {
			hostPort = u.Host
			insecure = u.Scheme != "https"
		}
		expOpts := []otlptracehttp.Option{
			otlptracehttp.WithEndpoint(hostPort),
		}
		if insecure {
			expOpts = append(expOpts, otlptracehttp.WithInsecure())
		}
		exp, err := otlptracehttp.New(ctx, expOpts...)
		if err != nil {
			initErr = fmt.Errorf("create otlp exporter: %w", err)
		} else {
			opts = append(opts, sdktrace.WithBatcher(exp))
		}
	}

	tp := sdktrace.NewTracerProvider(opts...)
	otel.SetTracerProvider(tp)
	return tp.Shutdown, initErr
}

func StartRunSpan(ctx context.Context, name string) (context.Context, trace.Span, string, string) {
	tracer := otel.Tracer("ghostuser-control-plane")
	ctx, span := tracer.Start(ctx, name, trace.WithSpanKind(trace.SpanKindClient))
	sc := span.SpanContext()
	traceID := sc.TraceID().String()
	carrier := propagation.MapCarrier{}
	otel.GetTextMapPropagator().Inject(ctx, carrier)
	tp := carrier.Get("traceparent")
	return ctx, span, traceID, tp
}
