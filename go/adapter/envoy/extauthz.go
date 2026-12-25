// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package envoy é o adaptador do Envoy ext_authz v3 por gRPC (envoy.service.auth.v3.Authorization/Check, BK-E10,
// BK-E49). O ext_authz HTTP (http_service) é servido por adapter/httpapi em /v1/authz. Traduz e não decide: o
// veredito vem do core.Adapter, que pergunta ao gate.
package envoy

import (
	"context"
	"log"
	"net"
	"strings"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	rpcstatus "google.golang.org/genproto/googleapis/rpc/status"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/protobuf/types/known/structpb"

	"possessiosec.com/possessio/go/adapter/core"
	"possessiosec.com/possessio/go/challenge"
	"possessiosec.com/possessio/go/internal/handover"
)

// partialBody é o cabeçalho que o Envoy põe quando mandou só parte do corpo (allow_partial_message).
const partialBody = "x-envoy-auth-partial-body"

// ExtAuthz atende o Envoy. O chamador vem do transporte: mTLS (credentials.TLSInfo) ou o chamador de loopback
// declarado (perfil A).
type ExtAuthz struct {
	authv3.UnimplementedAuthorizationServer
	Adapter *core.Adapter
	Callers core.Callers
}

func (s *ExtAuthz) caller(ctx context.Context) core.Caller {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return core.Caller{}
	}
	if ti, ok := p.AuthInfo.(credentials.TLSInfo); ok {
		st := ti.State
		return s.Callers.Resolve(p.Addr, &st)
	}
	return s.Callers.Resolve(p.Addr, nil)
}

// Request traduz o CheckRequest do Envoy para o pedido do núcleo.
func Request(req *authv3.CheckRequest, caller core.Caller) (core.Request, bool) {
	http := req.GetAttributes().GetRequest().GetHttp()
	if http.GetPath() == "" || http.GetMethod() == "" {
		return core.Request{}, false
	}
	headers := make(map[string][]string, len(http.GetHeaders()))
	for k, v := range http.GetHeaders() {
		headers[k] = append(headers[k], v)
	}
	partial := len(headers[partialBody]) == 1 && headers[partialBody][0] == "true"
	delete(headers, partialBody)
	body := http.GetRawBody()
	if len(body) == 0 && http.GetBody() != "" {
		body = []byte(http.GetBody())
	}
	// corpo parcial não conta como visto: o guard trata como só cabeçalhos
	// o par visto pelo Envoy é o sujeito do desafio anti-robô sem prova DPoP (BK-CH14)
	source := req.GetAttributes().GetSource().GetAddress().GetSocketAddress().GetAddress()
	return core.Request{RequestID: http.GetId(), Method: http.GetMethod(), Path: http.GetPath(), Authority: http.GetHost(),
		SourceAddress: source, Headers: headers, Caller: caller, Body: body, BodySeen: len(body) > 0 && !partial}, true
}

// Response traduz o veredito para a resposta do Envoy. A pontuação de risco vai nos metadados dinâmicos, na
// passagem e na recusa (S-0033, BK-RS30); a chave do aparelho validado, só na passagem (S-0029).
func Response(v core.Verdict) *authv3.CheckResponse {
	r := response(v)
	r.DynamicMetadata = riskMetadata(v.Risk)
	// Na passagem, a chave do aparelho validado vai como metadado para o balde por aparelho do Envoy depois do gate
	// (S-0029, BK-L7-13); metadado dinâmico nunca chega ao backend.
	if v.Forward && v.RateKey != "" {
		if r.DynamicMetadata == nil {
			r.DynamicMetadata = &structpb.Struct{Fields: map[string]*structpb.Value{}}
		}
		r.DynamicMetadata.Fields["possessio-device"] = structpb.NewStringValue(v.RateKey)
	}
	return r
}

func response(v core.Verdict) *authv3.CheckResponse {
	if !v.Forward {
		r := denied(v.Status, v.ResponseHeaders, v.Body)
		den := r.GetDeniedResponse()
		for _, c := range v.ResponseCookies {
			den.Headers = append(den.Headers, appendOption("set-cookie", c))
		}
		return r
	}
	ok := &authv3.OkHttpResponse{}
	for k, x := range v.UpstreamSet {
		ok.Headers = append(ok.Headers, option(k, x))
	}
	ok.HeadersToRemove = append(ok.HeadersToRemove, v.RemoveAfterSet()...) // o Envoy remove depois de escrever
	// cabeçalhos de resposta ao cliente na passagem: o passe do desafio anti-robô (possessio-pass, BK-CH15)
	for k, x := range v.ResponseHeaders {
		ok.ResponseHeadersToAdd = append(ok.ResponseHeadersToAdd, option(k, x))
	}
	// Set-Cookie do re-onboarding (S-0018): acrescentados aos do backend, nunca por cima
	for _, c := range v.ResponseCookies {
		ok.ResponseHeadersToAdd = append(ok.ResponseHeadersToAdd, appendOption("set-cookie", c))
	}
	return &authv3.CheckResponse{Status: &rpcstatus.Status{Code: 0}, HttpResponse: &authv3.CheckResponse_OkResponse{OkResponse: ok}}
}

// Check atende o Envoy; qualquer falha vira recusa.
func (s *ExtAuthz) Check(ctx context.Context, req *authv3.CheckRequest) (resp *authv3.CheckResponse, err error) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("ext_authz: falha, recusando: %v", r)
			resp, err = Response(core.Unavailable("unavailable.INTERNAL", nil)), nil
		}
	}()
	r, ok := Request(req, s.caller(ctx))
	if !ok {
		return Response(core.Unavailable("unavailable.INTERNAL", nil)), nil
	}
	return Response(s.Adapter.Check(r)), nil
}

func option(k, v string) *corev3.HeaderValueOption {
	return &corev3.HeaderValueOption{Header: &corev3.HeaderValue{Key: k, Value: v},
		AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD}
}

// appendOption acrescenta sem sobrescrever: um Set-Cookie por cabeçalho.
func appendOption(k, v string) *corev3.HeaderValueOption {
	return &corev3.HeaderValueOption{Header: &corev3.HeaderValue{Key: k, Value: v},
		AppendAction: corev3.HeaderValueOption_APPEND_IF_EXISTS_OR_ADD}
}

func denied(status int, headers map[string]string, body string) *authv3.CheckResponse {
	code := typev3.StatusCode_Forbidden
	if status >= 100 && status <= 599 { // faixa HTTP: a conversão para int32 não transborda (gosec G115)
		if _, known := typev3.StatusCode_name[int32(status)]; known {
			code = typev3.StatusCode(int32(status))
		}
	}
	den := &authv3.DeniedHttpResponse{Status: &typev3.HttpStatus{Code: code}}
	for k, v := range headers {
		den.Headers = append(den.Headers, option(k, v))
	}
	if body != "" {
		den.Body = body
		// o corpo do gate é JSON, menos o que o re-onboarding responde com o próprio content-type (HTML)
		if _, has := headers["content-type"]; !has {
			den.Headers = append(den.Headers, option("content-type", "application/json"))
		}
	}
	grpcCode := int32(7) // PERMISSION_DENIED
	switch status {
	case 401:
		grpcCode = 16 // UNAUTHENTICATED
	case 503:
		grpcCode = 14 // UNAVAILABLE
	case 429:
		grpcCode = 8 // RESOURCE_EXHAUSTED: desafio anti-robô (BK-CH05)
	}
	return &authv3.CheckResponse{Status: &rpcstatus.Status{Code: grpcCode}, HttpResponse: &authv3.CheckResponse_DeniedResponse{DeniedResponse: den}}
}

// Serve escuta o ext_authz (127.0.0.1 no perfil A; com opts de TLS nos outros).
func Serve(lis net.Listener, s *ExtAuthz, opts ...grpc.ServerOption) error {
	return ServeUntil(nil, lis, s, opts...)
}

// ServeUntil é Serve com saída sem queda (BK-OP61): responde ao teste de saúde gRPC e, quando d manda sair, avisa,
// continua respondendo até a borda desviar e só então fecha.
func ServeUntil(d *handover.Drainer, lis net.Listener, s *ExtAuthz, opts ...grpc.ServerOption) error {
	g := grpc.NewServer(append([]grpc.ServerOption{grpc.MaxRecvMsgSize(1 << 20)}, opts...)...)
	authv3.RegisterAuthorizationServer(g, s)
	return d.Serve(g, lis)
}

// riskMetadata vai ao Envoy como metadado dinâmico do ext_authz, para o log de acesso (S-0033, BK-RS30):
// %DYNAMIC_METADATA(envoy.filters.http.ext_authz:possessio_risk_points)%. Nil sem pontuação.
func riskMetadata(r *challenge.Risk) *structpb.Struct {
	if r == nil {
		return nil
	}
	f := map[string]*structpb.Value{
		"possessio_risk_points":  structpb.NewNumberValue(float64(r.Points)),
		"possessio_risk_reasons": structpb.NewStringValue(strings.Join(r.Reasons, ",")),
	}
	if r.Behavior != nil {
		f["possessio_behavior_score"] = structpb.NewNumberValue(*r.Behavior)
		f["possessio_behavior_source"] = structpb.NewStringValue(r.BehaviorSource)
	}
	return &structpb.Struct{Fields: f}
}
