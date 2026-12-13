// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package zone

import (
	"regexp"
	"strings"
)

// Idiomas dos nomes do banco (BK-Z89). Nome de tabela e de coluna se escreve em letras latinas sem acento: quem
// programa em hindi, árabe, bengali, urdu, suaíli ou tâmil nomeia as tabelas em inglês; na China, no Japão, na Rússia
// e no Vietnã os sistemas usam inglês ou a língua local transliterada (pinyin, romaji, translit, vietnamita sem
// diacrítico). Por isso estes 13 idiomas cobrem perto de 80% das pessoas do mundo no que importa aqui, que é o nome
// que aparece no catálogo. O idioma dos nomes é detectado pelas palavras da própria aplicação; as páginas do
// labirinto continuam em português ou inglês.
//
// Cada idioma traz nomes de esquema, sufixos de coluna (os de cada cultura: `_cd`, `_kbn`, `_ymd` no Japão; iniciais
// de pinyin na China) e um dicionário de 24 palavras por setor, já sem acento e com `_` entre palavras.

type nameLang struct {
	code          string
	schemas       []string
	fieldSuffixes []string
	sectors       map[string][]string // setor → palavras
}

var sectorNames = []string{"education", "erp", "finance", "health", "insurance", "retail"}

// ordem: inglês e português primeiro (desempate), depois por número de pessoas alcançadas
var rawNames = []struct {
	code, schemas, fields                              string
	finance, health, retail, erp, education, insurance string
}{
	{code: "es", schemas: "nucleo app legado stg rep auditoria integ bkp_2023 cobranza clientes", fields: "cod estado fecha monto tipo ref flag obs en por",
		finance:   "cuenta saldo prestamo cuota pago transferencia extracto tarjeta credito debito interes comision contrato convenio nomina factura libro_mayor liquidacion sucursal limite garantia cartera cobro recibo",
		health:    "paciente cita examen receta medico clinica procedimiento diagnostico ingreso alta seguro reclamo laboratorio resultado medicamento dosis sala cama derivacion consulta historia_clinica alergia triaje agenda",
		retail:    "producto pedido carrito caja catalogo categoria precio descuento cupon existencia inventario envio entrega devolucion tienda cliente resena favorito sku proveedor promocion cesta boleta fidelidad",
		erp:       "proveedor compra requisicion almacen despacho material costo centro_costo presupuesto empleado planilla activo depreciacion impuesto factura asiento diario vendedor recepcion produccion lote ruta flete contrato",
		education: "alumno curso grupo matricula nota profesor semestre examen tarea asistencia plan_estudios asignatura campus expediente colegiatura beca horario clase modulo certificado biblioteca docente programa periodo",
		insurance: "poliza siniestro prima cobertura asegurado beneficiario corredor cotizacion endoso renovacion deducible vehiculo inmueble riesgo suscripcion propuesta cuota asistencia plan adicional agente certificado vigencia inspeccion"},
	{code: "zh", schemas: "core app jiu stg baobiao shenji jicheng bkp_2023 jifei crm", fields: "bm zt rq je lx bh bz sj czr flag",
		finance:   "zhanghu yue daikuan fenqi zhifu zhuanzhang duizhangdan yinhangka xinyong jieji lixi shouxufei hetong xieyi gongzi fapiao zongzhang jiesuan wangdian edu danbao touzi shoukuan jizhang",
		health:    "huanzhe guahao jiancha chufang yisheng zhensuo shoushu zhenduan ruyuan chuyuan yibao baoxiao huayan jieguo yaopin jiliang bingqu chuangwei zhuanzhen jiuzhen bingli guomin fenzhen paiban",
		retail:    "shangpin dingdan gouwuche shouyin mulu fenlei jiage zhekou youhuiquan kucun pandian fahuo peisong tuihuo mendian kehu pingjia shoucang huohao gongyingshang cuxiao goumai xiaopiao jifen",
		erp:       "gongyingshang caigou shenqing cangku chuku wuliao chengben chengben_zhongxin yusuan yuangong xinchou zichan zhejiu shuiwu fapiao pingzheng rizhang xiaoshou ruku shengchan pici luxian yunfei hetong",
		education: "xuesheng kecheng banji xueji chengji jiaoshi xueqi kaoshi zuoye kaoqin peiyang_fangan kemu xiaoqu chengjidan xuefei jiangxuejin kebiao ketang mokuai zhengshu tushuguan yuanxi zhuanye xuenian",
		insurance: "baodan lipei baofei baozhang toubaoren shouyiren jingjiren baojia pigai xubao mianpei cheliang caichan fengxian hebao toubaodan jiaofei jiuyuan xianzhong fujiaxian dailiren baoxian_pingzheng baoxianqi kanyan"},
	{code: "fr", schemas: "noyau app ancien stg rapport audit integ bkp_2023 facturation crm", fields: "code statut date montant type ref flag note le par",
		finance:   "compte solde pret echeance paiement virement releve carte credit debit interet frais contrat convention paie facture grand_livre reglement agence plafond garantie portefeuille recouvrement prelevement",
		health:    "patient rendez_vous examen ordonnance medecin clinique acte diagnostic admission sortie mutuelle remboursement laboratoire resultat medicament dose service lit orientation consultation dossier_medical allergie triage planning",
		retail:    "produit commande panier caisse catalogue categorie prix remise coupon stock inventaire expedition livraison retour magasin client avis favori reference fournisseur promotion achat ticket fidelite",
		erp:       "fournisseur achat demande entrepot expedition article cout centre_cout budget salarie paie immobilisation amortissement taxe facture ecriture journal vendeur reception fabrication lot tournee fret contrat",
		education: "eleve cours classe inscription note enseignant semestre examen devoir presence programme matiere campus releve_notes frais_scolarite bourse horaire lecon module certificat bibliotheque faculte cursus periode",
		insurance: "police sinistre prime garantie assure beneficiaire courtier devis avenant renouvellement franchise vehicule bien risque souscription proposition echeance assistance formule option agent attestation echeancier expertise"},
	{code: "ru", schemas: "yadro app staroe stg otchet audit integ bkp_2023 billing crm", fields: "kod status data summa tip ref priznak prim dt kto",
		finance:   "schet ostatok kredit platezh perevod vypiska karta debet protsent komissiya dogovor soglashenie zarplata schet_faktura glavnaya_kniga raschet filial limit zalog portfel vzyskanie provodka valyuta vklad",
		health:    "patsient priem obsledovanie retsept vrach klinika protsedura diagnoz gospitalizatsiya epikriz strakhovka vozmeshchenie laboratoriya rezultat preparat doza otdelenie koika napravlenie poseshchenie istoriya_bolezni allergiya triazh raspisanie",
		retail:    "tovar zakaz korzina kassa katalog kategoriya tsena skidka kupon ostatki inventarizatsiya otgruzka dostavka vozvrat magazin klient otzyv izbrannoe artikul postavshchik aktsiya pokupka chek loyalnost",
		erp:       "postavshchik zakupka zayavka sklad otgruzka material zatraty tsentr_zatrat byudzhet sotrudnik zarplata osnovnoe_sredstvo amortizatsiya nalog schet_faktura provodka zhurnal prodavets priemka proizvodstvo partiya marshrut frakht dogovor",
		education: "student kurs gruppa zachislenie otsenka prepodavatel semestr ekzamen zadanie poseshchaemost uchebny_plan predmet kampus zachetka oplata stipendiya raspisanie zanyatie modul sertifikat biblioteka fakultet programma period",
		insurance: "polis ubytok premiya pokrytie strakhovatel vygodopriobretatel broker raschet_stoimosti dopolnenie prodlenie franshiza transport imushchestvo risk otsenka_riska zayavlenie vznos assistans tarif optsiya agent svidetelstvo srok osmotr"},
	{code: "id", schemas: "inti app lama stg laporan audit integrasi bkp_2023 tagihan crm", fields: "kode status tgl jumlah jenis ref flag ket oleh pada",
		finance:   "rekening saldo pinjaman angsuran pembayaran transfer mutasi kartu kredit debit bunga biaya kontrak perjanjian gaji tagihan buku_besar penyelesaian cabang limit jaminan portofolio penagihan jurnal",
		health:    "pasien janji_temu pemeriksaan resep dokter klinik tindakan diagnosis rawat_inap pulang asuransi klaim laboratorium hasil obat dosis bangsal tempat_tidur rujukan kunjungan rekam_medis alergi triase jadwal",
		retail:    "produk pesanan keranjang kasir katalog kategori harga diskon kupon stok inventaris pengiriman antar retur toko pelanggan ulasan favorit sku pemasok promosi pembelian struk poin",
		erp:       "pemasok pembelian permintaan gudang pengiriman bahan biaya pusat_biaya anggaran karyawan penggajian aset penyusutan pajak faktur jurnal buku penjual penerimaan produksi batch rute ongkir kontrak",
		education: "siswa kursus kelas pendaftaran nilai guru semester ujian tugas kehadiran kurikulum mata_pelajaran kampus transkrip uang_kuliah beasiswa jadwal pelajaran modul sertifikat perpustakaan fakultas program periode",
		insurance: "polis klaim premi pertanggungan tertanggung penerima_manfaat pialang penawaran endorsemen perpanjangan risiko_sendiri kendaraan properti risiko penjaminan proposal cicilan bantuan paket rider agen sertifikat masa_berlaku survei"},
	{code: "de", schemas: "kern app alt stg bericht revision integ bkp_2023 faktura crm", fields: "nr status datum betrag typ ref kz bem am von",
		finance:   "konto saldo kredit rate zahlung ueberweisung auszug karte gutschrift lastschrift zins gebuehr vertrag vereinbarung gehalt rechnung hauptbuch abrechnung filiale limit sicherheit depot inkasso buchung",
		health:    "patient termin untersuchung rezept arzt klinik eingriff diagnose aufnahme entlassung versicherung leistung labor befund medikament dosis station bett einweisung besuch akte allergie triage dienstplan",
		retail:    "produkt bestellung warenkorb kasse katalog kategorie preis rabatt gutschein bestand inventur versand lieferung retoure filiale kunde bewertung merkliste artikelnummer lieferant aktion einkauf beleg treue",
		erp:       "lieferant einkauf anforderung lager versand material kosten kostenstelle budget mitarbeiter lohn anlage abschreibung steuer rechnung buchung journal verkaeufer wareneingang fertigung charge route fracht vertrag",
		education: "schueler kurs klasse anmeldung note lehrer semester pruefung aufgabe anwesenheit lehrplan fach campus zeugnis gebuehr stipendium stundenplan unterricht modul zertifikat bibliothek fakultaet studiengang zeitraum",
		insurance: "police schaden praemie deckung versicherter beguenstigter makler angebot nachtrag verlaengerung selbstbehalt fahrzeug objekt risiko zeichnung antrag rate assistance tarif zusatz vertreter nachweis laufzeit gutachten"},
	{code: "ja", schemas: "core app kyu stg repoto kansa renkei bkp_2023 seikyu crm", fields: "cd kbn ymd kingaku shubetsu ref flg biko dt sha",
		finance:   "koza zandaka yushi hensai shiharai furikomi meisai kado shinyo hikiotoshi risoku tesuryo keiyaku kyotei kyuyo seikyusho motocho kessai shiten gendogaku tanpo shisan nyukin shiwake",
		health:    "kanja yoyaku kensa shohosen ishi kurinikku shujutsu shindan nyuin taiin hoken seikyu kensashitsu kekka yakuhin toyoryo byoto byosho shokaijo jushin karute arerugi toriaji kinmu",
		retail:    "shohin chumon kato reji katarogu kategori kakaku waribiki kupon zaiko tanaoroshi shukka haiso henpin tenpo kokyaku rebyu okiniiri hinban shiiresaki kyanpen konyu reshito pointo",
		erp:       "shiiresaki kobai irai soko shukka buhin genka bumon yosan shain kyuyo shisan genka_shokyaku zei seikyusho shiwake nikki hanbai nyuka seisan rotto haisoroute unchin keiyaku",
		education: "gakusei kamoku kurasu nyugaku seiseki kyoin gakki shiken kadai shusseki karikyuramu kyoka kyanpasu seisekisho jugyoryo shogakukin jikanwari jugyo moju shomeisho toshokan gakubu gakka nendo",
		insurance: "shoken hokenkin hokenryo hosho hihokensha uketorinin dairiten mitsumori tokuyaku koshin menseki sharyo zaisan risuku hikiuke moshikomi bunkatsu sabisu puran shuyaku boshunin shomei kikan chosa"},
	{code: "tr", schemas: "cekirdek app eski stg rapor denetim entegre bkp_2023 tahsilat crm", fields: "kod durum tarih tutar tip ref flag aciklama zaman kullanici",
		finance:   "hesap bakiye kredi taksit odeme havale ekstre kart alacak borc faiz masraf sozlesme protokol maas fatura defter mutabakat sube limit teminat portfoy tahsilat fis",
		health:    "hasta randevu muayene recete doktor klinik islem teshis yatis taburcu sigorta provizyon laboratuvar sonuc ilac doz servis yatak sevk ziyaret dosya alerji triyaj nobet",
		retail:    "urun siparis sepet kasa katalog kategori fiyat indirim kupon stok envanter sevkiyat teslimat iade magaza musteri yorum favori stok_kodu tedarikci kampanya satin_alma makbuz sadakat",
		erp:       "tedarikci satin_alma talep depo sevkiyat malzeme maliyet masraf_merkezi butce personel bordro demirbas amortisman vergi fatura yevmiye kayit satici kabul uretim parti rota navlun sozlesme",
		education: "ogrenci ders sinif kayit not ogretmen donem sinav odev devam mufredat brans kampus transkript harc burs ders_programi ders_saati modul sertifika kutuphane fakulte bolum yil",
		insurance: "police hasar prim teminat sigortali lehtar broker teklif zeyilname yenileme muafiyet arac konut risk tanzim teklif_formu taksit asistans paket ek_teminat acente belge vade ekspertiz"},
	{code: "vi", schemas: "core app cu stg bao_cao kiem_toan tich_hop bkp_2023 cuoc crm", fields: "ma trang_thai ngay so_tien loai ref co ghi_chu luc nguoi",
		finance:   "tai_khoan so_du khoan_vay ky_han thanh_toan chuyen_khoan sao_ke the_ngan_hang tin_dung ghi_no lai_suat phi hop_dong thoa_thuan luong hoa_don so_cai quyet_toan chi_nhanh han_muc tai_san_dam_bao danh_muc thu_no but_toan",
		health:    "benh_nhan lich_hen xet_nghiem don_thuoc bac_si phong_kham thu_thuat chan_doan nhap_vien xuat_vien bao_hiem thanh_toan_bh phong_xet_nghiem ket_qua thuoc lieu_dung khoa giuong chuyen_vien kham benh_an di_ung phan_loai lich_truc",
		retail:    "san_pham don_hang gio_hang thu_ngan danh_muc_sp loai_hang gia giam_gia ma_giam_gia ton_kho kiem_ke xuat_kho giao_hang tra_hang cua_hang khach_hang danh_gia yeu_thich ma_sp nha_cung_cap khuyen_mai mua_hang bien_lai tich_diem",
		erp:       "nha_cung_cap mua_hang yeu_cau kho xuat_kho vat_tu chi_phi trung_tam_chi_phi ngan_sach nhan_vien bang_luong tai_san khau_hao thue hoa_don chung_tu nhat_ky nguoi_ban nhap_kho san_xuat lo_hang tuyen cuoc_van hop_dong",
		education: "hoc_sinh khoa_hoc lop ghi_danh diem giao_vien hoc_ky ky_thi bai_tap diem_danh chuong_trinh mon_hoc co_so bang_diem hoc_phi hoc_bong thoi_khoa_bieu buoi_hoc mo_dun chung_chi thu_vien khoa_vien nganh nam_hoc",
		insurance: "hop_dong_bh boi_thuong phi_bh quyen_loi nguoi_duoc_bh nguoi_thu_huong moi_gioi bao_gia sua_doi tai_tuc muc_khau_tru xe_co tai_san_bh rui_ro tham_dinh ho_so_yc ky_dong_phi cuu_ho goi_bh dieu_khoan_bs dai_ly giay_chung_nhan thoi_han giam_dinh"},
	{code: "it", schemas: "nucleo app legacy stg report audit integ bkp_2023 fatturazione crm", fields: "cod stato data importo tipo rif flag note il da",
		finance:   "conto saldo prestito rata pagamento bonifico estratto carta credito debito interesse commissione contratto convenzione stipendio fattura libro_mastro regolamento filiale fido garanzia portafoglio incasso movimento",
		health:    "paziente appuntamento esame ricetta medico clinica intervento diagnosi ricovero dimissione assicurazione rimborso laboratorio referto farmaco dose reparto letto impegnativa visita cartella_clinica allergia triage agenda",
		retail:    "prodotto ordine carrello cassa catalogo categoria prezzo sconto coupon giacenza inventario spedizione consegna reso negozio cliente recensione preferito sku fornitore promozione acquisto scontrino fedelta",
		erp:       "fornitore acquisto richiesta magazzino spedizione materiale costo centro_costo budget dipendente cedolino cespite ammortamento imposta fattura registrazione giornale venditore ricevimento produzione lotto percorso trasporto contratto",
		education: "studente corso classe iscrizione voto docente semestre esame compito presenza piano_studi materia campus libretto retta borsa orario lezione modulo certificato biblioteca facolta programma periodo",
		insurance: "polizza sinistro premio copertura assicurato beneficiario broker preventivo appendice rinnovo franchigia veicolo immobile rischio sottoscrizione proposta rata assistenza piano garanzia agente certificato scadenza perizia"},
	{code: "pl", schemas: "rdzen app stare stg raport audyt integracja bkp_2023 rozliczenia crm", fields: "kod status data kwota typ ref flaga uwagi czas kto",
		finance:   "rachunek saldo kredyt rata platnosc przelew wyciag karta uznanie obciazenie odsetki prowizja umowa porozumienie wynagrodzenie faktura ksiega_glowna rozliczenie oddzial limit zabezpieczenie portfel windykacja ksiegowanie",
		health:    "pacjent wizyta badanie recepta lekarz przychodnia zabieg rozpoznanie przyjecie wypis ubezpieczenie refundacja laboratorium wynik lek dawka oddzial_szpitalny lozko skierowanie porada dokumentacja alergia triaz grafik",
		retail:    "produkt zamowienie koszyk kasa katalog kategoria cena rabat kupon stan_magazynowy inwentaryzacja wysylka dostawa zwrot sklep klient opinia ulubione indeks dostawca promocja zakup paragon lojalnosc",
		erp:       "dostawca zakup zapotrzebowanie magazyn wysylka material koszt centrum_kosztow budzet pracownik lista_plac srodek_trwaly amortyzacja podatek faktura dekret dziennik sprzedawca przyjecie_towaru produkcja partia trasa fracht umowa",
		education: "uczen kurs klasa zapis ocena nauczyciel semestr egzamin zadanie obecnosc program_nauczania przedmiot kampus indeks_ocen czesne stypendium plan_zajec lekcja modul certyfikat biblioteka wydzial kierunek okres",
		insurance: "polisa szkoda skladka ochrona ubezpieczony uposazony broker oferta aneks wznowienie udzial_wlasny pojazd nieruchomosc ryzyko ocena_ryzyka wniosek rata assistance pakiet klauzula agent zaswiadczenie okres_ochrony likwidacja"},
}

var nameLangs []*nameLang

var reName = regexp.MustCompile(`^[a-z][a-z_]{1,31}$`)

func init() {
	for _, w := range strings.Fields(`contrasena clave mot_de_passe passwort kennwort parola sifre mima pasuwado kata_sandi mat_khau haslo parol
		dni curp rut nif nie siret tckimlik cmnd cccd npwp nik pesel inn snils mynumber shenfenzheng`) {
		sensitive[w] = true
	}
	mk := func(code string, schemas, fields []string, pick func(sector string) []string) *nameLang {
		nl := &nameLang{code: code, schemas: schemas, fieldSuffixes: fields, sectors: map[string][]string{}}
		for _, s := range sectorNames {
			for _, w := range pick(s) {
				if w = strings.ReplaceAll(identifier(w), " ", "_"); nameOK(w) {
					nl.sectors[s] = append(nl.sectors[s], w)
				}
			}
		}
		return nl
	}
	nameLangs = append(nameLangs,
		mk("en", lexEN.schemas, lexEN.fieldSuffixes, func(s string) []string { return sectors[s][0] }),
		mk("pt", lexPT.schemas, lexPT.fieldSuffixes, func(s string) []string { return sectors[s][1] }))
	for _, r := range rawNames {
		by := map[string]string{"finance": r.finance, "health": r.health, "retail": r.retail, "erp": r.erp, "education": r.education, "insurance": r.insurance}
		nameLangs = append(nameLangs, mk(r.code, strings.Fields(r.schemas), strings.Fields(r.fields), func(s string) []string { return strings.Fields(by[s]) }))
	}
}

// nameOK vale para palavra dos nossos dicionários: identificador sem acento, nada sensível, nada proibido.
func nameOK(w string) bool {
	if !reName.MatchString(w) || !IsSafe(w) {
		return false
	}
	for _, p := range strings.Split(w, "_") {
		if sensitive[p] {
			return false
		}
	}
	return !sensitive[w]
}

func nameLangOf(code string) *nameLang {
	for _, nl := range nameLangs {
		if nl.code == code {
			return nl
		}
	}
	return nameLangs[0]
}

// hits conta quantas palavras do dicionário aparecem no vocabulário colhido. Palavra composta conta quando todas as
// partes de 3 letras ou mais apareceram (a rota `/khach-hang` vira `khach` e `hang`).
func (nl *nameLang) hits(sector string, have func(string) bool) int {
	n := 0
	for _, w := range nl.sectors[sector] {
		parts, long := strings.Split(w, "_"), 0
		ok := true
		for _, p := range parts {
			if len(p) < 3 {
				continue
			}
			long++
			if !have(p) && !have(singular(p)) {
				ok = false
				break
			}
		}
		if ok && long > 0 {
			n++
		}
	}
	return n
}

// pool é o vocabulário de nomes do idioma: o setor detectado ou, sem setor, todos.
func (nl *nameLang) pool(sector string) []string {
	if ws := nl.sectors[sector]; len(ws) > 0 {
		return ws
	}
	var all []string
	for _, s := range sectorNames {
		all = append(all, nl.sectors[s]...)
	}
	return all
}

// candidates são os idiomas que disputam a detecção: os marcados na instalação, na ordem da lista, ou os 13. Código
// desconhecido é ignorado; se nada sobra, valem os 13.
func candidates(marked []string) []*nameLang {
	var out []*nameLang
	for _, nl := range nameLangs {
		if contains(marked, nl.code) {
			out = append(out, nl)
		}
	}
	if len(out) == 0 {
		return nameLangs
	}
	return out
}

// ParseLangs lê POSSESSIO_DECEIVE_LANGS ("auto" ou "pt,es").
func ParseLangs(v string) []string {
	var out []string
	for _, c := range strings.Split(v, ",") {
		if c = strings.TrimSpace(strings.ToLower(c)); c != "" && c != "auto" {
			out = append(out, c)
		}
	}
	return out
}
