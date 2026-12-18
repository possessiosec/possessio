// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package reonboard

import (
	"html"
	"strings"
	"time"
)

// Idiomas da documentação e das mensagens (BK-O35).
var languages = []string{"en", "pt-BR", "es", "zh-Hans"}

// pickLang escolhe o idioma a partir do Accept-Language, entre os quatro.
func pickLang(accept, def string) string {
	for _, part := range strings.Split(accept, ",") {
		tag := strings.TrimSpace(strings.SplitN(part, ";", 2)[0])
		low := strings.ToLower(tag)
		switch {
		case low == "pt-br" || low == "pt":
			return "pt-BR"
		case strings.HasPrefix(low, "zh"):
			return "zh-Hans"
		case strings.HasPrefix(low, "es"):
			return "es"
		case strings.HasPrefix(low, "en"):
			return "en"
		}
	}
	for _, l := range languages {
		if l == def {
			return def
		}
	}
	return "en"
}

type texts struct {
	codeSubject, codeBody, noticeSubject, noticeBody, deviceSubject, deviceBody, uniform, unsupported, unsupportedHow, signIn, checking, form, held, reverify, offer string
}

// Nenhum texto traz link: o endereço oficial vai como texto, sem esquema (BK-O31).
var catalog = map[string]texts{
	"en": {
		codeSubject:    "{app}: your verification code",
		codeBody:       "Your {app} verification code is {code}.\nRequested at {time} from {country}.\nType it only on {address}, in the page that asked for it. Nobody from {app} will ask you for this code.\nIf you did not ask for it, ignore this message.",
		noticeSubject:  "{app}: a passkey was added to your account",
		noticeBody:     "A passkey was added to your {app} account at {time} from {country}.\nIf it was not you, call the help desk and give the report code {report}.",
		deviceSubject:  "{app}: a new device signed in with your passkey",
		deviceBody:     "A new device signed in to your {app} account with your passkey at {time} from {country}.\nIf it was not you, call the help desk and give the report code {report}.",
		uniform:        "If the data is right, we sent a code to the e-mail on file. Type it below.",
		unsupported:    "Your browser is not supported by {app}.",
		unsupportedHow: "This service needs a browser that keeps your session bound to this device. Update your browser to the latest version, or switch to another up-to-date browser, and open {address} again. You can also use the official app.",
		signIn:         "Sign in with your passkey to continue.",
		checking:       "Checking your browser…",
		form:           "Enter your current login and password to set up a passkey.",
		held:           "Your passkey is waiting for review. The help desk will contact you.",
		reverify:       "Confirm your login to receive a verification code by e-mail.",
		offer:          "Protect your account with a passkey?",
	},
	"pt-BR": {
		codeSubject:    "{app}: seu código de verificação",
		codeBody:       "Seu código de verificação do {app} é {code}.\nPedido em {time}, de {country}.\nDigite-o somente em {address}, na página que o pediu. Ninguém do {app} vai pedir este código.\nSe não foi você que pediu, ignore esta mensagem.",
		noticeSubject:  "{app}: uma passkey foi adicionada à sua conta",
		noticeBody:     "Uma passkey foi adicionada à sua conta do {app} em {time}, de {country}.\nSe não foi você, ligue para o atendimento e informe o código {report}.",
		deviceSubject:  "{app}: um aparelho novo entrou com a sua passkey",
		deviceBody:     "Um aparelho novo entrou na sua conta do {app} com a sua passkey em {time}, de {country}.\nSe não foi você, ligue para o atendimento e informe o código {report}.",
		uniform:        "Se os dados estiverem certos, enviamos um código para o e-mail cadastrado. Digite-o abaixo.",
		unsupported:    "O seu navegador não é suportado por {app}.",
		unsupportedHow: "Este serviço precisa de um navegador que prenda a sua sessão a este aparelho. Atualize o navegador para a versão mais recente, ou troque por outro navegador atualizado, e abra {address} de novo. Você também pode usar o aplicativo oficial.",
		signIn:         "Entre com a sua passkey para continuar.",
		checking:       "Verificando o seu navegador…",
		form:           "Informe o seu login e a sua senha atuais para criar uma passkey.",
		held:           "A sua passkey aguarda revisão. O atendimento vai entrar em contato.",
		reverify:       "Confirme o seu login para receber um código de verificação por e-mail.",
		offer:          "Proteger a sua conta com uma passkey?",
	},
	"es": {
		codeSubject:    "{app}: su código de verificación",
		codeBody:       "Su código de verificación de {app} es {code}.\nSolicitado el {time} desde {country}.\nEscríbalo solo en {address}, en la página que lo pidió. Nadie de {app} le pedirá este código.\nSi no lo pidió, ignore este mensaje.",
		noticeSubject:  "{app}: se añadió una passkey a su cuenta",
		noticeBody:     "Se añadió una passkey a su cuenta de {app} el {time} desde {country}.\nSi no fue usted, llame al soporte e indique el código {report}.",
		deviceSubject:  "{app}: un dispositivo nuevo inició sesión con su passkey",
		deviceBody:     "Un dispositivo nuevo inició sesión en su cuenta de {app} con su passkey el {time} desde {country}.\nSi no fue usted, llame al soporte e indique el código {report}.",
		uniform:        "Si los datos son correctos, enviamos un código al correo registrado. Escríbalo abajo.",
		unsupported:    "Su navegador no es compatible con {app}.",
		unsupportedHow: "Este servicio necesita un navegador que mantenga su sesión ligada a este dispositivo. Actualice su navegador a la versión más reciente, o cambie a otro navegador actualizado, y vuelva a abrir {address}. También puede usar la aplicación oficial.",
		signIn:         "Inicie sesión con su passkey para continuar.",
		checking:       "Verificando su navegador…",
		form:           "Escriba su usuario y contraseña actuales para crear una passkey.",
		held:           "Su passkey espera revisión. El soporte se pondrá en contacto.",
		reverify:       "Confirme su usuario para recibir un código de verificación por correo.",
		offer:          "¿Proteger su cuenta con una passkey?",
	},
	"zh-Hans": {
		codeSubject:    "{app}：您的验证码",
		codeBody:       "您的 {app} 验证码是 {code}。\n请求时间 {time}，来自 {country}。\n请只在 {address} 上请求该验证码的页面中输入。{app} 的工作人员不会向您索要此验证码。\n如果不是您本人请求，请忽略此消息。",
		noticeSubject:  "{app}：您的账户添加了一个通行密钥",
		noticeBody:     "您的 {app} 账户于 {time} 从 {country} 添加了一个通行密钥。\n如果不是您本人操作，请联系客服并提供报告代码 {report}。",
		deviceSubject:  "{app}：有新设备使用您的通行密钥登录",
		deviceBody:     "有新设备于 {time} 从 {country} 使用您的通行密钥登录了您的 {app} 账户。\n如果不是您本人操作，请联系客服并提供报告代码 {report}。",
		uniform:        "如果信息正确，我们已向登记的邮箱发送验证码。请在下方输入。",
		unsupported:    "{app} 不支持您的浏览器。",
		unsupportedHow: "此服务需要能将会话绑定到本设备的浏览器。请将浏览器更新到最新版本，或换用其他最新的浏览器，然后重新打开 {address}。您也可以使用官方应用。",
		signIn:         "请使用通行密钥登录以继续。",
		checking:       "正在检查您的浏览器…",
		form:           "请输入您当前的登录名和密码以创建通行密钥。",
		held:           "您的通行密钥正在等待审核，客服会与您联系。",
		reverify:       "请确认您的登录名，以通过邮件接收验证码。",
		offer:          "使用通行密钥保护您的账户？",
	},
}

func fill(s string, kv map[string]string) string {
	for k, v := range kv {
		s = strings.ReplaceAll(s, "{"+k+"}", v)
	}
	return s
}

// renderCode monta a mensagem com o código: nome da aplicação, hora, país e o endereço oficial em texto.
func renderCode(lang, app, address, code, country string, at time.Time) (string, string) {
	t := catalog[lang]
	kv := map[string]string{"app": app, "address": address, "code": code, "country": country, "time": at.UTC().Format("2006-01-02 15:04 UTC")}
	return fill(t.codeSubject, kv), fill(t.codeBody, kv)
}

// renderNotice monta o aviso de passkey nova com o código para o atendimento.
func renderNotice(lang, app, report, country string, at time.Time) (string, string) {
	t := catalog[lang]
	kv := map[string]string{"app": app, "report": report, "country": country, "time": at.UTC().Format("2006-01-02 15:04 UTC")}
	return fill(t.noticeSubject, kv), fill(t.noticeBody, kv)
}

func renderDeviceNotice(lang, app, report, country string, at time.Time) (string, string) {
	t := catalog[lang]
	kv := map[string]string{"app": app, "report": report, "country": country, "time": at.UTC().Format("2006-01-02 15:04 UTC")}
	return fill(t.deviceSubject, kv), fill(t.deviceBody, kv)
}

// page monta uma página mínima; os textos vêm do catálogo e o resto é escapado.
func page(lang, title, body string) []byte {
	return []byte(`<!doctype html><html lang="` + html.EscapeString(lang) + `"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>` +
		html.EscapeString(title) + `</title></head><body><main><p>` + html.EscapeString(title) + `</p>` + body + `</main></body></html>`)
}
