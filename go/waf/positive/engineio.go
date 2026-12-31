// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package positive

// Engine.IO connection parameters (BK-PM35). A socket.io client sends a new cache buster (t) and a new session id
// (sid) in every connection, and picks a transport. They are tokens of the protocol, not input of the application:
// what a window of learning saw of them (a class, a length, a few values) says nothing about the next one, and
// judging them as ordinary text refused clients that did nothing wrong. On the one path of the protocol their form is
// fixed here instead. A parameter the route never learned is still unknown_name, and a repeated one still
// repeated_name.
const (
	maxEngineIOToken     = 64 // sid has 20 characters, t up to about 14
	maxEngineIOTransport = 16 // polling, websocket, webtransport
)

// engineIOParam judges the values of one parameter of an Engine.IO request. covered is false when the parameter, or
// the request, is not one of the protocol, and the learned model decides.
func engineIOParam(s Shape, name string, vs []Value) (ok, covered bool) {
	if !engineIOPath(s) {
		return false, false
	}
	var limit int
	var allowed map[string]bool
	switch name {
	case "sid", "t":
		limit = maxEngineIOToken
		allowed = map[string]bool{ClassDigit: true, ClassLower: true, ClassUpper: true, "p:-": true, "p:_": true}
		if name == "t" {
			allowed["p:."] = true // the client adds ".<n>" to two timestamps of the same millisecond
		}
	case "transport":
		limit = maxEngineIOTransport
		allowed = map[string]bool{ClassLower: true}
	default:
		return false, false
	}
	for _, v := range vs {
		if v.Type != "text" || v.Len == 0 || v.Len > limit {
			return false, true
		}
		for _, c := range v.Classes {
			if !allowed[c] {
				return false, true
			}
		}
	}
	return true, true
}

// engineIOPath: exactly /socket.io/, whatever the method. Its shape is two segments, the second one empty.
func engineIOPath(s Shape) bool {
	last := s.Values["@p1"]
	return (s.Route == `GET 2 "socket.io"` || s.Route == `POST 2 "socket.io"`) && len(last) == 1 && last[0].Len == 0
}
