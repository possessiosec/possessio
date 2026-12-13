// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package decoy

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	filterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// Processing modes. The filter's static mode is ModeHeaders; possessio-decoy asks for the others with
// mode_override, and Envoy's allowed_override_modes must list exactly them.
var (
	ModeHeaders = &filterv3.ProcessingMode{RequestHeaderMode: filterv3.ProcessingMode_SEND,
		ResponseHeaderMode: filterv3.ProcessingMode_SKIP, RequestBodyMode: filterv3.ProcessingMode_NONE,
		ResponseBodyMode: filterv3.ProcessingMode_NONE, RequestTrailerMode: filterv3.ProcessingMode_SKIP,
		ResponseTrailerMode: filterv3.ProcessingMode_SKIP}
	// ModeForm buffers a URL-encoded form (BK-Y22, BK-Y17).
	ModeForm = &filterv3.ProcessingMode{RequestHeaderMode: filterv3.ProcessingMode_SEND,
		ResponseHeaderMode: filterv3.ProcessingMode_SKIP, RequestBodyMode: filterv3.ProcessingMode_BUFFERED,
		ResponseBodyMode: filterv3.ProcessingMode_NONE, RequestTrailerMode: filterv3.ProcessingMode_SKIP,
		ResponseTrailerMode: filterv3.ProcessingMode_SKIP}
	// ModeWatch sends the response headers of a page candidate.
	ModeWatch = &filterv3.ProcessingMode{RequestHeaderMode: filterv3.ProcessingMode_SEND,
		ResponseHeaderMode: filterv3.ProcessingMode_SEND, RequestBodyMode: filterv3.ProcessingMode_NONE,
		ResponseBodyMode: filterv3.ProcessingMode_NONE, RequestTrailerMode: filterv3.ProcessingMode_SKIP,
		ResponseTrailerMode: filterv3.ProcessingMode_SKIP}
	// ModeInsert buffers the body of an HTML page with a known length (BK-Y12).
	ModeInsert = &filterv3.ProcessingMode{RequestHeaderMode: filterv3.ProcessingMode_SEND,
		ResponseHeaderMode: filterv3.ProcessingMode_SEND, RequestBodyMode: filterv3.ProcessingMode_NONE,
		ResponseBodyMode: filterv3.ProcessingMode_BUFFERED, RequestTrailerMode: filterv3.ProcessingMode_SKIP,
		ResponseTrailerMode: filterv3.ProcessingMode_SKIP}
)

// ExtProc is the Envoy ext_proc server of possessio-decoy. It never refuses a request: every path ends in "pass
// unchanged" or in a divert to the zone, and an internal failure is "pass unchanged".
type ExtProc struct {
	extprocv3.UnimplementedExternalProcessorServer
	e *Engine
}

// NewExtProc wraps the engine.
func NewExtProc(e *Engine) *ExtProc { return &ExtProc{e: e} }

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
	n, err := strconv.Atoi(one(h, ":status"))
	if err != nil {
		return 0
	}
	return n
}

func setHeaders(kv [][2]string) *extprocv3.HeaderMutation {
	m := &extprocv3.HeaderMutation{}
	for _, x := range kv {
		m.SetHeaders = append(m.SetHeaders, &corev3.HeaderValueOption{
			Header:       &corev3.HeaderValue{Key: x[0], RawValue: []byte(x[1])},
			AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD})
	}
	return m
}

// divert sets the zone headers and asks Envoy to pick the route again (S-0027).
func divert(v Verdict) *extprocv3.CommonResponse {
	return &extprocv3.CommonResponse{HeaderMutation: setHeaders(v.SetHeaders), ClearRouteCache: true}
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
		var resp *extprocv3.ProcessingResponse
		switch r := msg.Request.(type) {
		case *extprocv3.ProcessingRequest_RequestHeaders:
			var v Verdict
			x, v = s.e.Request(headers(r.RequestHeaders.GetHeaders()))
			hr := &extprocv3.HeadersResponse{}
			resp = &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_RequestHeaders{RequestHeaders: hr}}
			switch {
			case v.Divert:
				hr.Response = divert(v)
			case v.WantBody && !r.RequestHeaders.GetEndOfStream():
				resp.ModeOverride = ModeForm
			case v.WatchResponse:
				resp.ModeOverride = ModeWatch
			}
		case *extprocv3.ProcessingRequest_RequestBody:
			br := &extprocv3.BodyResponse{}
			resp = &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_RequestBody{RequestBody: br}}
			if x != nil && r.RequestBody.GetEndOfStream() {
				v := s.e.RequestBody(x, r.RequestBody.GetBody())
				cr := &extprocv3.CommonResponse{}
				if v.Divert {
					cr = divert(v)
				}
				if v.Body != nil {
					cr.BodyMutation = &extprocv3.BodyMutation{Mutation: &extprocv3.BodyMutation_Body{Body: v.Body}}
					if cr.HeaderMutation == nil {
						cr.HeaderMutation = &extprocv3.HeaderMutation{}
					}
					cr.HeaderMutation.SetHeaders = append(cr.HeaderMutation.SetHeaders,
						setHeaders([][2]string{{"content-length", strconv.Itoa(len(v.Body))}}).SetHeaders...)
				}
				if v.Divert || v.Body != nil {
					br.Response = cr
				}
			}
		case *extprocv3.ProcessingRequest_ResponseHeaders:
			resp = &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ResponseHeaders{
				ResponseHeaders: &extprocv3.HeadersResponse{}}}
			if x != nil {
				h := headers(r.ResponseHeaders.GetHeaders())
				if s.e.ResponseHeaders(x, statusOf(h), h).Buffer && !r.ResponseHeaders.GetEndOfStream() {
					resp.ModeOverride = ModeInsert
				}
			}
		case *extprocv3.ProcessingRequest_ResponseBody:
			br := &extprocv3.BodyResponse{}
			resp = &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ResponseBody{ResponseBody: br}}
			if x != nil && r.ResponseBody.GetEndOfStream() {
				if v := s.e.ResponseBody(x, r.ResponseBody.GetBody()); v.Body != nil {
					br.Response = &extprocv3.CommonResponse{HeaderMutation: setHeaders(v.SetHeaders),
						BodyMutation: &extprocv3.BodyMutation{Mutation: &extprocv3.BodyMutation_Body{Body: v.Body}}}
				}
			}
		case *extprocv3.ProcessingRequest_RequestTrailers:
			resp = &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_RequestTrailers{
				RequestTrailers: &extprocv3.TrailersResponse{}}}
		case *extprocv3.ProcessingRequest_ResponseTrailers:
			resp = &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ResponseTrailers{
				ResponseTrailers: &extprocv3.TrailersResponse{}}}
		default:
			continue
		}
		if err := stream.Send(resp); err != nil {
			return err
		}
	}
}

// MaxMessage is the largest gRPC message accepted: the document limit ceiling plus headers.
const MaxMessage = 16<<20 + 1<<20

// Serve runs the gRPC server until the listener closes.
func Serve(lis net.Listener, s *ExtProc) error {
	g := grpc.NewServer(grpc.MaxRecvMsgSize(MaxMessage))
	extprocv3.RegisterExternalProcessorServer(g, s)
	return g.Serve(lis)
}

// ServeTLS serves over mTLS, accepting only the listed SPIFFE IDs (BK-H50), like possessio-egress.
func ServeTLS(lis net.Listener, s *ExtProc, cfg *tls.Config, callers map[string]bool) error {
	if cfg == nil || cfg.ClientAuth != tls.RequireAndVerifyClientCert || len(callers) == 0 {
		return errors.New("possessio-decoy: mTLS needs a verified client certificate and at least one SPIFFE ID")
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
