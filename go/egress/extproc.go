// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package egress

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strings"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	filterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// The two processing modes possessio-egress asks for with mode_override (BK-QC13). Envoy's
// allowed_override_modes must list exactly these.
var (
	// ModeLogin buffers the request body of the login route; the response headers are already sent.
	ModeLogin = &filterv3.ProcessingMode{RequestHeaderMode: filterv3.ProcessingMode_SEND,
		ResponseHeaderMode: filterv3.ProcessingMode_SEND, RequestBodyMode: filterv3.ProcessingMode_BUFFERED,
		ResponseBodyMode: filterv3.ProcessingMode_NONE, RequestTrailerMode: filterv3.ProcessingMode_SKIP,
		ResponseTrailerMode: filterv3.ProcessingMode_SKIP}
	// ModeCovered buffers the response body of a covered route.
	ModeCovered = &filterv3.ProcessingMode{RequestHeaderMode: filterv3.ProcessingMode_SEND,
		ResponseHeaderMode: filterv3.ProcessingMode_SEND, RequestBodyMode: filterv3.ProcessingMode_NONE,
		ResponseBodyMode: filterv3.ProcessingMode_BUFFERED, RequestTrailerMode: filterv3.ProcessingMode_SKIP,
		ResponseTrailerMode: filterv3.ProcessingMode_SKIP}
)

// ExtProc is the Envoy ext_proc server of possessio-egress.
type ExtProc struct {
	extprocv3.UnimplementedExternalProcessorServer
	g *Guard
}

func NewExtProc(g *Guard) *ExtProc { return &ExtProc{g: g} }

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

func statusOf(h [][2]string) int {
	n := 0
	for _, c := range headerOne(h, ":status") {
		if c < '0' || c > '9' {
			return 0
		}
		n = n*10 + int(c-'0')
	}
	return n
}

func refuse(stream extprocv3.ExternalProcessor_ProcessServer, status int) error {
	code := typev3.StatusCode_Forbidden
	if status == 503 {
		code = typev3.StatusCode_ServiceUnavailable
	}
	return stream.Send(&extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ImmediateResponse{
		ImmediateResponse: &extprocv3.ImmediateResponse{
			Status:  &typev3.HttpStatus{Code: code},
			Headers: &extprocv3.HeaderMutation{SetHeaders: []*corev3.HeaderValueOption{{Header: &corev3.HeaderValue{Key: "content-type", RawValue: []byte("text/plain")}}}},
			Body:    []byte("forbidden\n"),
			Details: "possessio_egress",
		}}})
}

// Process handles one HTTP exchange.
func (s *ExtProc) Process(stream extprocv3.ExternalProcessor_ProcessServer) error {
	var x *Exchange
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
			var v Verdict
			x, v = s.g.Request(Request{Headers: headers(r.RequestHeaders.GetHeaders())})
			if v.Block {
				if err := refuse(stream, v.Status); err != nil {
					return err
				}
				continue
			}
			resp := &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_RequestHeaders{
				RequestHeaders: &extprocv3.HeadersResponse{}}}
			if v.StripAcceptEncoding {
				resp.GetRequestHeaders().Response = &extprocv3.CommonResponse{
					HeaderMutation: &extprocv3.HeaderMutation{RemoveHeaders: []string{"accept-encoding"}}}
			}
			switch {
			case v.WantRequestBody && !r.RequestHeaders.GetEndOfStream():
				resp.ModeOverride = ModeLogin
			case v.WantResponseBody:
				resp.ModeOverride = ModeCovered
			}
			if err := stream.Send(resp); err != nil {
				return err
			}
		case *extprocv3.ProcessingRequest_RequestBody:
			if x == nil || !r.RequestBody.GetEndOfStream() {
				return refuse(stream, 503) // BUFFERED sends one message (BK-QC15)
			}
			s.g.RequestBody(x, r.RequestBody.GetBody())
			if err := stream.Send(&extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_RequestBody{
				RequestBody: &extprocv3.BodyResponse{}}}); err != nil {
				return err
			}
		case *extprocv3.ProcessingRequest_ResponseHeaders:
			if x == nil {
				return refuse(stream, 503)
			}
			h := headers(r.ResponseHeaders.GetHeaders())
			if v := s.g.ResponseHeaders(x, statusOf(h), h); v.Block {
				if err := refuse(stream, v.Status); err != nil {
					return err
				}
				continue
			}
			if err := stream.Send(&extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ResponseHeaders{
				ResponseHeaders: &extprocv3.HeadersResponse{}}}); err != nil {
				return err
			}
		case *extprocv3.ProcessingRequest_ResponseBody:
			if x == nil || !r.ResponseBody.GetEndOfStream() {
				return refuse(stream, 503)
			}
			if v := s.g.ResponseBody(x, r.ResponseBody.GetBody()); v.Block {
				if err := refuse(stream, v.Status); err != nil {
					return err
				}
				continue
			}
			if err := stream.Send(&extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ResponseBody{
				ResponseBody: &extprocv3.BodyResponse{}}}); err != nil {
				return err
			}
		case *extprocv3.ProcessingRequest_RequestTrailers:
			if err := stream.Send(&extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_RequestTrailers{
				RequestTrailers: &extprocv3.TrailersResponse{}}}); err != nil {
				return err
			}
		case *extprocv3.ProcessingRequest_ResponseTrailers:
			if err := stream.Send(&extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ResponseTrailers{
				ResponseTrailers: &extprocv3.TrailersResponse{}}}); err != nil {
				return err
			}
		}
	}
}

// MaxMessage is the largest gRPC message accepted: the body limit ceiling plus headers.
const MaxMessage = 16<<20 + 1<<20

// Serve runs the gRPC server until the listener closes.
func Serve(lis net.Listener, s *ExtProc) error {
	g := grpc.NewServer(grpc.MaxRecvMsgSize(MaxMessage))
	extprocv3.RegisterExternalProcessorServer(g, s)
	return g.Serve(lis)
}

// ServeTLS serves over mTLS: cfg must require a verified client certificate and callers lists the SPIFFE IDs
// allowed (Envoy), checked on the verified leaf of each stream, as in possessio-waf (BK-H50).
func ServeTLS(lis net.Listener, s *ExtProc, cfg *tls.Config, callers map[string]bool) error {
	if cfg == nil || cfg.ClientAuth != tls.RequireAndVerifyClientCert || len(callers) == 0 {
		return errors.New("possessio-egress: mTLS needs a verified client certificate and at least one SPIFFE ID")
	}
	g := grpc.NewServer(grpc.MaxRecvMsgSize(MaxMessage), grpc.Creds(credentials.NewTLS(cfg)),
		grpc.StreamInterceptor(func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, h grpc.StreamHandler) error {
			if !callerAllowed(ss.Context(), callers) {
				return status.Error(codes.PermissionDenied, "caller not allowed")
			}
			return h(srv, ss)
		}))
	extprocv3.RegisterExternalProcessorServer(g, s)
	return g.Serve(lis)
}

func callerAllowed(ctx context.Context, callers map[string]bool) bool {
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
