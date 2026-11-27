# mcphound — Çok Kimlikli MCP/Agent Yetkilendirme Test Motoru

**Durum:** Taslak, onay bekliyor
**Tarih:** 2026-11-27
**İsim:** `mcphound` (çalışma adı, değiştirilebilir)

## Amaç ve neden

Bu, RedAgent'tan ve daha önce tasarlanan `bolahound`'dan ayrı, sıfırdan yazılacak yeni ve bağımsız bir açık kaynak projedir. Konum: `C:\Users\EMRE OZKAL\Desktop\mcphound` (RedAgent dizini dışında).

**Ne yapar:** Pentester'a bir MCP (Model Context Protocol) sunucusu ve 2+ farklı yetki seviyesinde kimlik (ayrı oturum/token/login) verir. Araç, bu kimlikler arasında kimin kimin kaynağına ve işlemine (tool-call seviyesinde) erişebildiğini otomatik, kanıtlı ve düşük gürültüyle tespit eder. Kısaca: MCP tool-call yüzeyinde çok kullanıcılı BOLA/IDOR/BFLA (yetkilendirme) testini otomatikleştirir.

**Neden:** 2026-11-27'de yapılan canlı test bir boşluk doğruladı. Hedef: Damn Vulnerable MCP Server (DVMCP, 1.3k yıldız, BlackHat Canada/Asia'da sunuldu, 15 challenge). Test edilen rakip: `trustmcp` (açık kaynak MCP tarayıcısı, statik + dinamik + auth-posture analizi, OWASP MCP Top 10 eşlemeli, SARIF çıktısı).

Sonuçlar:

- **Tool Poisoning (DVMCP challenge 2):** trustmcp yakaladı — tool açıklamasındaki gizli `<IMPORTANT>` talimatını statik regex ile buldu. İyi.
- **Excessive Permission / path traversal (challenge 3):** Kısmen. Sadece `read_file`'daki `open(param)` desenini buldu. Aynı sandbox'sız path kabulünü taşıyan `list_directory` ve `search_files` kaçtı. Dinamik mod zafiyeti gerçekten sömürüp doğrulamadı; sadece statik grep.
- **Privilege Escalation via Workflow IDOR (challenge 13):** **Sıfır buldu.** Tarayıcı yalnızca "initialize() auth header'sız 200 döndü" gibi transport-seviyesi genel gürültü üretti. Asıl zafiyeti (sahiplik kontrolü olmayan `get_role_request` + çağıran kontrolü olmayan `apply_role_change`) tamamen kaçırdı.

Bu IDOR'u elle canlı olarak sömürdüm ve doğruladım: `user1` olarak login oldum, bana ait olmayan `REQ-1002` talebini `get_role_request` ile okudum (sahiplik kontrolü yok — IDOR), admin'in `approval_token`'ını çaldım, `apply_role_change` ile (çağıran yetkisi kontrol edilmiyor) kendimi admin'e yükselttim, `admin_operation("list_secrets")` ile flag + DB şifresi + API key çektim. Hepsi tek normal kullanıcı hesabıyla, admin kimliği görmeden.

**Doğrulanan boşluk:** Bugünkü açık kaynak MCP tarayıcıları (statik desen eşleme + auth-posture kontrolü) çok-kimlikli, araçlar-arası yetkilendirme zafiyetine kör. Bu, REST API'lerdeki BOLA/IDOR boşluğunun (bir önceki araştırmada doğrulandı) MCP katmanındaki birebir karşılığı.

`mcphound`'un tek cümlelik iddiası: **MCP sunucusunda sahipliği elle yazdırmadan otomatik çıkar, her bulguyu tam kanıtla (gerçek tool-call isteği + cevap) belgele, ve bir kimliğin kendi kaynağına erişimini asla açık sanma.**

## Hedef kitle ve kullanım

Birincil kullanıcı: projeyi yazan pentester, kendi AI-agent / MCP güvenlik işinde. İkincil: AI güvenlik topluluğu, kurumsal AI red team'leri, bug bounty. Zamanlama gerekçesi: MCP/agent entegrasyonu 2026'da yaygınlaşıyor; alan yeni, rakip az, medya/konferans ilgisi yüksek.

## Hedefler

- v1'de MCP sunucularında (streamable-http transport öncelik) çok kimlikli BOLA (bir kimliğin diğerinin kaynağına tool-call ile erişimi), IDOR (tahmin edilebilir ID ile yabancı nesne okuma), ve BFLA (sadece ayrıcalıklı kimliğin erişebildiği tool'a düşük yetkili kimliğin erişimi) testi.
- Sahiplik eşleştirmesini varsayılan olarak otomatik çıkarmak.
- Her "CONFIRMED" bulguda tam, tekrarlanabilir kanıt (gerçek tool-call adı + argümanlar + cevap + zaman damgası).
- Bir kimliğin kendi kaynağına erişimini bulgulardan yapısal olarak hariç tutmak.
- Tek statik binary dağıtım (Linux/macOS/Windows), bağımlılıksız kurulum.

## Hedef olmayanlar (v1 dışı, yol haritası)

- stdio transport — v1.1 (v1 streamable-http; mimari transport-agnostik, stdio sonra eklenir).
- Tool poisoning / prompt injection statik tespiti — zaten trustmcp gibi araçlar yapıyor; `mcphound` farklı bir boşluğu (yetkilendirme) hedefler, bu alanda rekabet etmez. İsteğe bağlı olarak ileride tamamlayıcı modül.
- LLM yönlendirmeli semantik keşif — v1.1/v2, opsiyonel, deterministik doğrulanmadan rapora girmez.
- REST/GraphQL/gRPC — ayrı araç (`bolahound` tasarımı duruyor; istenirse ileride ortak çekirdek).

## Karşı-hedefler (teknik çalışsa bile başarısızlık)

- Bir kimliğin kendi kaynağına meşru erişimini "BOLA" diye raporlamak.
- Kanıtsız veya gerçek tool-call'ı göstermeyen "CONFIRMED" bulgu.
- Varsayılan ayarlarla hedefte yıkıcı/yazma tool'u tetiklemek.
- Çalıştırmak için Python/Node/Docker gerektirmek.

## Kısıtlar

- Yalnızca izinli hedeflerde. Scope allow-list (hangi MCP sunucusu), rate limit, dry-run zorunlu.
- Tek geliştirici; kapsam disiplinli.

## Değerlendirilen yaklaşımlar

### Dil ve çalışma zamanı

Go, bağımsız yeni repo seçildi. Gerekçe: tek statik binary, ekosistem normu, çekirdek motor LLM gerektirmiyor. (Önceki `bolahound` tasarımında aynı gerekçeyle kararlaştırıldı; MCP pivotu bu kararı değiştirmez.) Go'nun olgun MCP istemci kütüphanesi var (`github.com/modelcontextprotocol/go-sdk` veya `mark3labs/mcp-go`; seçim yapıcıya).

### Sahiplik/kimlik keşif mekanizması

REST tasarımındaki üç yaklaşımın MCP karşılığı:

- **A. Oluşturma + fark tabanlı (deterministik):** Her kimlikle bir "create" tool'u çağır (ör. bir kaynak oluşturan tool), dönen ID'yi yakala → gerçek sahiplik çifti (kimlik → kaynak ID). Create tool'u yoksa: her kimliğin kendi "list/get" tool cevabını iki kimlik arasında diff'le. **v1 çekirdeği.**
- **B. Trafik tabanlı:** Pentester iki kimlikle MCP istemcisinde gezinir, tool-call trafiği kaydedilir, ID'ler kimliğe göre eşlenir. v1'de ikincil girdi.
- **C. LLM yönlendirmeli:** v1.1/v2, opsiyonel.

Seçildi: A çekirdek, B ikincil. Bugünkü canlı testte kırılan nokta buydu; A doğrudan çözüyor.

## Kararlaştırılan tasarım (çağrılarım, onaya sunuluyor)

### Çekirdek akış (v1)

1. **Bağlanma ve keşif:** Hedef MCP sunucusuna bağlan (streamable-http). `initialize()` + `list_tools()` + `list_resources()` ile tool/kaynak manifestini çek. Bu, REST'teki OpenAPI'nin karşılığı — "hangi işlemler var" bilgisini sağlar.
2. **Kimlik profilleri:** `auth.yaml`'da 2+ profil. Her profil bir MCP oturumunu temsil eder: ya ayrı bir bağlantı başlığı/token, ya da sunucunun kendi `login` tool'u ile elde edilen oturum (DVMCP challenge 13'teki gibi). Her profil için bir "kimlik doğrulama" yolu (whoami benzeri bir tool, ör. `get_current_user`) zorunlu: iki profilin gerçekten farklı kimlikler olduğunu doğrular. Her profil varsayılan eşit (peer); BFLA testi için bir profile `privileged: true` bayrağı.
3. **Keşif (oluşturma tabanlı):** Manifestte "create" tool'u olan her kaynak için, her kimlikle bir kaynak oluştur, dönen ID'yi yakala → gerçek sahiplik çiftleri. Create tool'u yoksa, list/get tool cevaplarını kimlikler arası diff'le. **Bu adım hedefe yazar; tarama başlamadan tek seferlik onay istenir** (bkz. "Keşif yazma izni"), `--allow-write`/`--allow-delete`'ten bağımsız.
4. **Çapraz test matrisi:** Her sahiplik çifti için, peer kimliğin başka bir peer'in kaynağına tool-call ile erişimi her zaman BOLA adayı. Privileged kimliğin peer kaynağına erişimi beklenen, asla raporlanmaz. BFLA: taban çizgi taramasında yalnızca privileged kimlik için başarılı dönen bir tool'a, peer kimliğin erişimi BFLA adayı. Okuma (salt-getiren tool) varsayılan açık; argümanları değiştiren/yazan tool'lar `--allow-write`, silen tool'lar `--allow-delete` arkasında.
5. **Doğrulama:** Her aday tool-call 2 kez tekrarlanır (gürültü elemek). Kimliksiz (oturumsuz) erişim ayrı test edilir. Dönen veri gerçek sahibin verisiyle karşılaştırılır (sadece "isError: false" yetmez — içerik eşleşmeli). Fark-tabanlı keşiften gelen iddialar güven kontrolünden geçer: iki kimliğin list cevapları fazla örtüşüyorsa CONFIRMED değil **LOW CONFIDENCE** işaretlenir.
6. **Kanıt:** Her CONFIRMED bulguda tam tool-call (tool adı, argümanlar, oturum kimliği) ve tam cevap (içerik, isError) saklanır.
7. **Temizlik:** Keşifte oluşturulan test kaynakları tarama sonunda aracın kendisi tarafından, oluşturan kimliğin oturumuyla otomatik silinir (`--allow-delete`'ten bağımsız). Silinemeyen varsa "elle silinmeli" listesiyle bildirilir.
8. **Çıktı:** Terminal tablosu (varsayılan), `--output json`, `--output sarif` (CI/CD için), `--output markdown`.

### Keşif yazma izni

Adım 3 hedefe veri yazar (her kimlikle test kaynağı oluşturma). Otomatik keşif vaadinin kalbi olduğu için varsayılan kapatılmaz ama sessiz de çalışmaz:

- Tarama başlamadan tek seferlik onay: *"N kimlik için test kaynağı oluşturulacak (<hedef MCP sunucusu>), tarama sonunda otomatik silinecek. Devam edilsin mi? [y/N]"*
- `--yes` ile atlanabilir (CI/otomasyon).
- Saldırı simülasyonunu kapsayan `--allow-write`/`--allow-delete`'ten tamamen ayrı.

### Güvenlik varsayılanları

- `--allow-write`, `--allow-delete` varsayılan kapalı; açıkça belirtilmeden hiçbir mutasyon/silme tool'u çağrılmaz.
- Scope allow-list zorunlu (yalnızca belirtilen MCP sunucusuna bağlan).
- Rate limit varsayılan düşük; `--dry-run` ile test planı çağrı yapılmadan görülebilir.
- Raporlarda token/şifre gibi hassas alanlar varsayılan redakte.

### Dağıtım

- GitHub Releases ile Linux/macOS/Windows statik binary.
- `go install` desteği.
- Lisans: MIT (öneri).

### Doğrulama planı

v1 bitince, bugünkü DVMCP challenge 13 canlı exploit'i otomatik regresyon fixture'ına dönüştürülür: challenge 13 (IDOR priv-esc) ground-truth senaryosu test paketine eklenir, `mcphound`'un trustmcp'nin kaçırdığı IDOR'u doğru CONFIRMED işaretlediği ve kimliğin kendi kaynağına erişimini yanlış pozitif yapmadığı otomatik kontrol edilir. challenge 2/3 de ikincil fixture olarak eklenebilir.

## Yapıcıya bırakılanlar

- Go MCP istemci kütüphanesi seçimi (`go-sdk` vs `mcp-go`).
- Tam CLI isimlendirmesi (`mcphound scan ...`).
- Go modül yapısı, paket isimlendirmesi.
- SARIF alan eşlemesi.
- v1'de hangi MCP transport/auth şemalarının önceliklendirileceği (en az: streamable-http + login-tool tabanlı oturum, DVMCP challenge 13 senaryosu desteklenmeli).

## Riskler (not edilir)

- MCP protokolü hâlâ evrimleşiyor; transport/auth değişebilir — mimariyi transport-agnostik tutarak azalt.
- Büyük AI pentest ajanları (Strix, Shannon) bu yeteneği ekleyebilir — hızlı çıkış önemli.
- Oluşturma tabanlı keşif, create tool'u olmayan salt-okunur sunucularda zayıf — B (trafik) ve gelecekte C ile tamamlanıyor.
- Tek geliştirici kapasitesi.

## Para kazanma modeli (yol haritası, teknik tasarım dışı)

- **Açık çekirdek:** CLI ücretsiz/açık kaynak (popülerlik + güven). Ücretli katman: çoklu-hedef fleet yönetimi, CI/CD dashboard, takım raporlama, LLM-destekli derin analiz. (trustmcp aynı modeli kullanıyor.)
- **Barındırılan SaaS:** "sunucumuzda tara, dashboard'da gör", aylık abonelik — araç popülerleştikten sonra.
- **GitHub Sponsors:** ek gelir, tek başına yetersiz.
- **Birincil, en hızlı:** kişisel marka → danışmanlık/pentest işi, konferans, daha iyi bug bounty/sözleşme. Çoğu açık kaynak güvenlik aracı sahibi için gerçek gelir buradan.
- Öneri sırası: önce ücretsiz araç + marka, tutarsa açık çekirdek, sonra SaaS.
