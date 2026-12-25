// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package egress

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"strings"
	"sync/atomic"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	filterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// The processing modes possessio-egress asks for with mode_override (BK-QC13). Envoy's allowed_override_modes must
// list exactly these. The partial forms never fail a message larger than Envoy's buffer: BUFFERED would answer 413 or
// 500 in its place, even in monitor.
var (
	// ModeLogin buffers the request body of the login route; the response headers are already sent.
	ModeLogin = &filterv3.ProcessingMode{RequestHeaderMode: filterv3.ProcessingMode_SEND,
		ResponseHeaderMode: filterv3.ProcessingMode_SEND, RequestBodyMode: filterv3.ProcessingMode_BUFFERED_PARTIAL,
		ResponseBodyMode: filterv3.ProcessingMode_NONE, RequestTrailerMode: filterv3.ProcessingMode_SKIP,
		ResponseTrailerMode: filterv3.ProcessingMode_SKIP}
	// ModeObserve streams the response body of a covered route in monitor: every piece goes on at once.
	ModeObserve = &filterv3.ProcessingMode{RequestHeaderMode: filterv3.ProcessingMode_SEND,
		ResponseHeaderMode: filterv3.ProcessingMode_SEND, RequestBodyMode: filterv3.ProcessingMode_NONE,
		ResponseBodyMode: filterv3.ProcessingMode_STREAMED, RequestTrailerMode: filterv3.ProcessingMode_SKIP,
		ResponseTrailerMode: filterv3.ProcessingMode_SKIP}
	// ModeCovered holds the response of a covered route in enforce, headers included, until the verdict.
	ModeCovered = &filterv3.ProcessingMode{RequestHeaderMode: filterv3.ProcessingMode_SEND,
		ResponseHeaderMode: filterv3.ProcessingMode_SEND, RequestBodyMode: filterv3.ProcessingMode_NONE,
		ResponseBodyMode: filterv3.ProcessingMode_BUFFERED_PARTIAL, RequestTrailerMode: filterv3.ProcessingMode_SKIP,
		ResponseTrailerMode: filterv3.ProcessingMode_SKIP}
)

// ExtProc is the Envoy ext_proc server of possessio-egress.
type ExtProc struct {
	extprocv3.UnimplementedExternalProcessorServer
	pick     func(Request) *Guard // nil result: the host has no guard, the exchange passes
	inFlight atomic.Int64         // bytes of streamed bodies in memory
}

// MaxInFlight bounds the streamed bodies kept in memory by all exchanges; past it a response goes unread and is counted.
const MaxInFlight = 32 << 20

// NewExtProc serves one guard for every host.
func NewExtProc(g *Guard) *ExtProc { return NewExtProcFor(func(Request) *Guard { return g }) }

// NewExtProcFor picks the guard by request.
func NewExtProcFor(pick func(Request) *Guard) *ExtProc { return &ExtProc{pick: pick} }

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

// ModeMetadata is the gRPC initial metadata each filter of the edge sends with its own mode: "observe" from
// possessio.egress_observe, "enforce" from possessio.egress (BK-QC18).
const ModeMetadata = "x-possessio-egress-mode"

// streamMode reads the mode of the stream from ModeMetadata: valid only once and with a known value.
func streamMode(ctx context.Context) (observe, valid bool) {
	md, _ := metadata.FromIncomingContext(ctx)
	v := md.Get(ModeMetadata)
	if len(v) != 1 {
		return false, false
	}
	switch v[0] {
	case "observe":
		return true, true
	case "enforce":
		return false, true
	}
	return false, false
}

// alarm goes to the log of the guard of the exchange, or to the process log before there is one.
func alarm(g *Guard, msg string) {
	if g != nil {
		g.log("possessio-egress: ALARM " + msg)
		return
	}
	log.Print("possessio-egress: ALARM " + msg)
}

// Process handles one HTTP exchange. The mode of the stream comes from ModeMetadata; ProcessingRequest's
// observability_mode only checks it (a disagreement is an alarm) and decides only when the metadata is missing,
// repeated or unknown: a synchronous stream (observability_mode false, only routes in enforce) is then refused with
// 503, and an observation stream is read as observation. On an observation stream (Envoy sends every piece without
// waiting and ignores any answer, BK-QC18) nothing is refused or held, so a route in enforce only records.
func (s *ExtProc) Process(stream extprocv3.ExternalProcessor_ProcessServer) error {
	var (
		x        *Exchange
		g        *Guard
		body     []byte
		lost     bool   // too large, or no memory left: the rest of the body is not kept
		login    []byte // request body of the login route, up to MaxLoginBody
		loginOff bool   // the login body passed the limit or the budget: it binds nothing
		wantBody bool   // the response body is read; any other body is let through unread
		obs      bool   // observation stream: nothing is refused or held
		decided  bool   // the mode was settled on the first message
		invalid  bool   // no valid metadata on a synchronous stream: refused (fail closed)
		warn     string // alarm to give once the guard of the exchange is known
	)
	mdObserve, mdValid := streamMode(stream.Context())
	defer func() { s.inFlight.Add(-int64(len(body) + len(login))) }()
	send := func(r *extprocv3.ProcessingResponse) error { return stream.Send(r) }
	deny := func(status int) error {
		if obs {
			return nil
		}
		return refuse(stream, status)
	}
	for {
		msg, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if !decided {
			decided = true
			po := msg.GetObservabilityMode()
			switch {
			case mdValid:
				obs = mdObserve
				if mdObserve != po {
					warn = "modo do stream diverge do observability_mode; vale o metadado"
				}
			case po:
				obs, warn = true, "modo do stream sem metadado válido; tratado como observação"
			default:
				invalid, warn = true, "modo do stream sem metadado válido; recusado"
			}
		}
		switch r := msg.Request.(type) {
		case *extprocv3.ProcessingRequest_RequestHeaders:
			req := Request{Headers: headers(r.RequestHeaders.GetHeaders()), Observe: obs}
			if invalid {
				alarm(s.pick(req), warn)
				return refuse(stream, 503)
			}
			var v Verdict
			if g = s.pick(req); g == nil {
				x, v = &Exchange{}, pass()
			} else {
				x, v = g.Request(req)
				x.budget = &s.inFlight
			}
			if warn != "" {
				alarm(g, warn)
				warn = ""
			}
			if v.Block {
				if err := deny(v.Status); err != nil {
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
			if v.WantRequestBody && !r.RequestHeaders.GetEndOfStream() {
				resp.ModeOverride = ModeLogin
			}
			if err := send(resp); err != nil {
				return err
			}
		case *extprocv3.ProcessingRequest_RequestBody:
			if x == nil {
				if invalid {
					alarm(nil, warn)
					return refuse(stream, 503)
				}
				return deny(503)
			}
			if g != nil && x.login && !loginOff { // any other request body is let through unread
				login, loginOff = s.collectLogin(login, r.RequestBody.GetBody())
				if r.RequestBody.GetEndOfStream() && !loginOff { // a login form larger than the limit binds nothing
					g.RequestBody(x, login)
				}
			}
			if err := send(&extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_RequestBody{
				RequestBody: &extprocv3.BodyResponse{}}}); err != nil {
				return err
			}
		case *extprocv3.ProcessingRequest_ResponseHeaders:
			if x == nil {
				if invalid {
					alarm(nil, warn)
					return refuse(stream, 503)
				}
				return deny(503)
			}
			h := headers(r.ResponseHeaders.GetHeaders())
			resp := &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ResponseHeaders{
				ResponseHeaders: &extprocv3.HeadersResponse{}}}
			if g != nil {
				v := g.ResponseHeaders(x, statusOf(h), h)
				if v.Block {
					if err := deny(v.Status); err != nil {
						return err
					}
					continue
				}
				wantBody = v.WantResponseBody && !r.ResponseHeaders.GetEndOfStream()
				if wantBody {
					resp.ModeOverride = ModeObserve
					if v.Hold {
						resp.ModeOverride = ModeCovered
					}
				}
			}
			if err := send(resp); err != nil {
				return err
			}
		case *extprocv3.ProcessingRequest_ResponseBody:
			if x == nil {
				if invalid {
					alarm(nil, warn)
					return refuse(stream, 503)
				}
				return deny(503)
			}
			chunk, eos := r.ResponseBody.GetBody(), r.ResponseBody.GetEndOfStream()
			if g != nil && wantBody && !x.streamed {
				v := pass()
				if eos {
					v = g.ResponseBody(x, chunk)
				} else if x.route != nil {
					v = g.uninspectable(x) // larger than the edge can hold (BK-QC15)
				}
				if v.Block {
					if err := deny(v.Status); err != nil {
						return err
					}
					continue
				}
			}
			if err := send(&extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ResponseBody{
				ResponseBody: &extprocv3.BodyResponse{}}}); err != nil {
				return err
			}
			if g != nil && wantBody && x.streamed { // the piece already went on: what follows costs the client nothing
				body, lost = s.collect(g, x, body, chunk, lost)
				if eos && !lost {
					g.ResponseBody(x, body)
				}
			}
		case *extprocv3.ProcessingRequest_RequestTrailers:
			if err := send(&extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_RequestTrailers{
				RequestTrailers: &extprocv3.TrailersResponse{}}}); err != nil {
				return err
			}
		case *extprocv3.ProcessingRequest_ResponseTrailers:
			if err := send(&extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ResponseTrailers{
				ResponseTrailers: &extprocv3.TrailersResponse{}}}); err != nil {
				return err
			}
		}
	}
}

// MaxLoginBody is the most of a login form kept to bind the user: the edge buffer of the installation.
const MaxLoginBody = 64 << 10

// collectLogin keeps the login form up to MaxLoginBody and the shared budget; past either it binds nobody.
func (s *ExtProc) collectLogin(login, chunk []byte) ([]byte, bool) {
	if len(login)+len(chunk) > MaxLoginBody {
		s.inFlight.Add(-int64(len(login)))
		return nil, true
	}
	if s.inFlight.Add(int64(len(chunk))) > MaxInFlight {
		s.inFlight.Add(-int64(len(login) + len(chunk)))
		return nil, true
	}
	return append(login, chunk...), false
}

// collect keeps a streamed body up to max_body and the shared budget. Past max_body the response is uninspectable;
// past the budget it is only counted, because the reason is this process and not the response.
func (s *ExtProc) collect(g *Guard, x *Exchange, body, chunk []byte, lost bool) ([]byte, bool) {
	if lost {
		return body, true
	}
	tooLarge := len(body)+len(chunk) > g.cfg.MaxBody
	if !tooLarge && s.inFlight.Add(int64(len(chunk))) <= MaxInFlight {
		return append(body, chunk...), false
	}
	if tooLarge {
		g.uninspectable(x)
	} else {
		s.inFlight.Add(-int64(len(chunk)))
		g.count(func(c *Counts) { c.Skipped++ })
	}
	s.inFlight.Add(-int64(len(body)))
	return nil, true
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
