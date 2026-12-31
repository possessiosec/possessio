// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package waf

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"possessiosec.com/possessio/go/bodylimit"
	"possessiosec.com/possessio/go/internal/handover"
)

// ExtProc is the Envoy ext_proc server (S-0021 variant B). Envoy sends the request headers and, for requests with a
// body, the buffered body (processing_mode: request_header_mode SEND, request_body_mode BUFFERED, the rest SKIP).
// The inspector can be swapped at run time (promotion to enforce) without dropping streams.
type ExtProc struct {
	extprocv3.UnimplementedExternalProcessorServer
	inspector atomic.Pointer[Inspector]
}

func NewExtProc(in *Inspector) *ExtProc {
	s := &ExtProc{}
	s.inspector.Store(in)
	return s
}

// Swap installs a new inspector (new mode or rule set); requests in flight finish with the old one.
func (s *ExtProc) Swap(in *Inspector) { s.inspector.Store(in) }

// Inspector is the inspector in force.
func (s *ExtProc) Inspector() *Inspector { return s.inspector.Load() }

// Mode is the mode of the inspector in force.
func (s *ExtProc) Mode() Mode { return s.inspector.Load().cfg.Mode }

// UpgradeMetadataKey is the gRPC metadata key the edge sets, with the value websocket, on the WebSocket route of an
// application with POSSESSIO_APP_n_WEBSOCKET=on (BK-WS03). That route asks for no body, so the handshake is decided on
// its headers; a body message on such a stream is refused.
const UpgradeMetadataKey = "x-possessio-upgrade"

// ProviderMetadataKey is the gRPC metadata key the edge sets when only a known provider can connect to it, or to the
// proxies in front of it (BK-PM39). The positive model then takes the headers that provider adds as the provider's.
const ProviderMetadataKey = "x-possessio-provider"

func (s *ExtProc) Process(stream extprocv3.ExternalProcessor_ProcessServer) error {
	in := s.inspector.Load()
	req := Request{Platform: streamPlatform(stream.Context()), BodyLimit: streamValue(stream.Context(), bodylimit.MetadataKey),
		Methods: streamValue(stream.Context(), MethodsMetadataKey), Provider: streamValue(stream.Context(), ProviderMetadataKey)}
	// BK-WS03: the edge's WebSocket route asks for no body and says so in metadata the client cannot reach; the
	// handshake is decided on its headers. The client's own Upgrade header never skips the body.
	upgrade := streamValue(stream.Context(), UpgradeMetadataKey) == "websocket"
	for {
		msg, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		switch r := msg.Request.(type) {
		case *extprocv3.ProcessingRequest_RequestHeaders:
			req.Headers = headers(r.RequestHeaders.GetHeaders())
			if r.RequestHeaders.GetEndOfStream() || upgrade {
				if err := respond(stream, in.Inspect(req), false); err != nil {
					return err
				}
				continue
			}
			// The body follows; decide when it arrives so header and body rules see the whole request.
			if err := stream.Send(&extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_RequestHeaders{
				RequestHeaders: &extprocv3.HeadersResponse{}}}); err != nil {
				return err
			}
		case *extprocv3.ProcessingRequest_RequestBody:
			if upgrade || !r.RequestBody.GetEndOfStream() {
				// An upgrade stream gets no body (request_body_mode NONE): one here is a configuration error.
				// BUFFERED sends one message; anything else is a configuration error: refuse (BK-WAF12).
				return respond(stream, Verdict{Block: true, WouldBlock: true, Status: 503}, true)
			}
			req.Body = r.RequestBody.GetBody()
			if err := respond(stream, in.Inspect(req), true); err != nil {
				return err
			}
		default:
			// Response phases and trailers are not requested; answer them as pass-through.
			if err := passThrough(stream, msg); err != nil {
				return err
			}
		}
	}
}

func headers(m *corev3.HeaderMap) [][2]string {
	out := make([][2]string, 0, len(m.GetHeaders()))
	for _, h := range m.GetHeaders() {
		v := h.GetValue()
		if len(h.GetRawValue()) > 0 {
			v = string(h.GetRawValue())
		}
		out = append(out, [2]string{strings.ToLower(h.GetKey()), v})
	}
	return out
}

// statusCode leva o status do veredito ao enum do Envoy. Fora de 100..599 (regra com status inválido) vira 403:
// o pedido continua recusado, só o código é corrigido.
func statusCode(s int) typev3.StatusCode {
	if s < 100 || s > 599 {
		return typev3.StatusCode_Forbidden
	}
	return typev3.StatusCode(s)
}

func respond(stream extprocv3.ExternalProcessor_ProcessServer, v Verdict, body bool) error {
	if v.Block {
		return stream.Send(&extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ImmediateResponse{
			ImmediateResponse: &extprocv3.ImmediateResponse{
				Status:  &typev3.HttpStatus{Code: statusCode(v.Status)},
				Body:    []byte("request refused\n"),
				Details: "possessio_waf",
			}}})
	}
	if body {
		return stream.Send(&extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_RequestBody{
			RequestBody: &extprocv3.BodyResponse{}}})
	}
	return stream.Send(&extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_RequestHeaders{
		RequestHeaders: &extprocv3.HeadersResponse{}}})
}

func passThrough(stream extprocv3.ExternalProcessor_ProcessServer, msg *extprocv3.ProcessingRequest) error {
	var resp extprocv3.ProcessingResponse
	switch msg.Request.(type) {
	case *extprocv3.ProcessingRequest_ResponseHeaders:
		resp.Response = &extprocv3.ProcessingResponse_ResponseHeaders{ResponseHeaders: &extprocv3.HeadersResponse{}}
	case *extprocv3.ProcessingRequest_ResponseBody:
		resp.Response = &extprocv3.ProcessingResponse_ResponseBody{ResponseBody: &extprocv3.BodyResponse{}}
	case *extprocv3.ProcessingRequest_RequestTrailers:
		resp.Response = &extprocv3.ProcessingResponse_RequestTrailers{RequestTrailers: &extprocv3.TrailersResponse{}}
	case *extprocv3.ProcessingRequest_ResponseTrailers:
		resp.Response = &extprocv3.ProcessingResponse_ResponseTrailers{ResponseTrailers: &extprocv3.TrailersResponse{}}
	default:
		return nil
	}
	return stream.Send(&resp)
}

// Serve runs the gRPC server until the listener closes or d leaves (BK-OP61).
func Serve(d *handover.Drainer, lis net.Listener, s *ExtProc) error {
	g := grpc.NewServer(grpc.MaxRecvMsgSize(1 << 20))
	extprocv3.RegisterExternalProcessorServer(g, s)
	return d.Serve(g, lis)
}

// ServeTLS atende o ext_proc por gRPC com mTLS (BK-H50, S-0028: Envoy → possessio-waf). cfg exige certificado de
// cliente; callers são os SPIFFE IDs aceitos, conferidos no certificado verificado de cada stream.
func ServeTLS(d *handover.Drainer, lis net.Listener, s *ExtProc, cfg *tls.Config, callers map[string]bool) error {
	if cfg == nil || cfg.ClientAuth != tls.RequireAndVerifyClientCert || len(callers) == 0 {
		return errors.New("possessio-waf: mTLS exige certificado de cliente verificado e ao menos um SPIFFE ID")
	}
	g := grpc.NewServer(grpc.MaxRecvMsgSize(1<<20), grpc.Creds(credentials.NewTLS(cfg)),
		grpc.StreamInterceptor(func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, h grpc.StreamHandler) error {
			if !CallerAllowed(ss.Context(), callers) {
				return status.Error(codes.PermissionDenied, "caller not allowed")
			}
			return h(srv, ss)
		}))
	extprocv3.RegisterExternalProcessorServer(g, s)
	return d.Serve(g, lis)
}

// CallerAllowed diz se o URI SAN (SPIFFE ID) da folha verificada está na lista.
func CallerAllowed(ctx context.Context, callers map[string]bool) bool {
	p, ok := peer.FromContext(ctx)
	if !ok {
		return false
	}
	info, ok := p.AuthInfo.(credentials.TLSInfo)
	if !ok || len(info.State.VerifiedChains) == 0 || len(info.State.VerifiedChains[0]) == 0 {
		return false
	}
	for _, u := range info.State.VerifiedChains[0][0].URIs {
		if callers[u.String()] {
			return true
		}
	}
	return false
}
