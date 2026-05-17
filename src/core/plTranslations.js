const TITLE_TRANSLATIONS = {
  "Official domain detected": "Wykryto oficjalną domenę",
  "Possible fake banking domain": "Możliwa fałszywa domena bankowa",
  "Financial/login page is not on an official banking domain": "Finanse lub logowanie poza oficjalną domeną",
  "Financial page is not on an official banking domain": "Strona finansowa poza oficjalną domeną",
  "Bank name combined with login/security wording": "Nazwa banku połączona ze słowami logowania",
  "Bank-like domain uses suspicious TLD": "Bankopodobna domena używa podejrzanej końcówki",
  "Bank login form submits outside official domain": "Formularz bankowy wysyła dane poza oficjalną domenę",
  "Punycode domain detected": "Wykryto domenę punycode",
  "Suspicious TLD": "Podejrzana końcówka domeny",
  "Domain shape looks risky": "Adres domeny wygląda ryzykownie",
  "Known brand appears in unofficial domain": "Znana marka w nieoficjalnej domenie",
  "HTTPS connection": "Połączenie HTTPS",
  "Sensitive page uses HTTP": "Strona wrażliwa używa HTTP",
  "Page uses HTTP": "Strona używa HTTP",
  "Page uses HTTPS": "Strona używa HTTPS",
  "Page does not use HTTPS": "Strona nie używa HTTPS",
  "Sensitive form submits over HTTP": "Formularz wrażliwy wysyła dane przez HTTP",
  "Sensitive link points to HTTP": "Link wrażliwy prowadzi do HTTP",
  "HTTP iframe detected": "Wykryto ramkę HTTP",
  "Mixed content detected": "Wykryto mieszane zasoby",
  "Passive mixed content detected": "Wykryto pasywne mieszane zasoby",
  "Suspicious redirect parameter detected": "Podejrzany parametr przekierowania",
  "Shortened link used near login or payment": "Skrócony link przy logowaniu lub płatności",
  "Shortened links detected": "Wykryto skrócone linki",
  "Risky executable download link": "Ryzykowny plik do pobrania",
  "Redirect-style links detected": "Linki z przekierowaniami",
  "Link points to IP address": "Link prowadzi do adresu IP",
  "Checkout points to unfamiliar external domain": "Checkout prowadzi na nieznaną domenę",
  "Link text does not match destination": "Tekst linku nie zgadza się z celem",
  "YouTube page contains scam-like content": "YouTube zawiera treści podobne do scamu",
  "GitHub page links to downloadable artifacts": "GitHub prowadzi do plików do pobrania",
  "Marketplace payment may be moved outside platform": "Płatność może być przenoszona poza platformę",
  "Marketplace/private seller caution": "Uwaga na zakupy od prywatnych sprzedających",
  "Suspicious small surcharge request": "Podejrzana prośba o małą dopłatę",
  "Parcel phishing wording detected": "Wykryto język phishingu paczkowego",
  "Account blocking pressure detected": "Presja blokady konta",
  "BLIK or SMS code request detected": "Prośba o kod BLIK lub SMS",
  "Prize or giveaway bait detected": "Podejrzana nagroda lub giveaway",
  "Sensitive Polish identity or payment data requested": "Prośba o wrażliwe dane płatnicze lub tożsamości",
  "Protected Polish brand mentioned on unofficial domain": "Chroniona marka na nieoficjalnej domenie",
  "AI context classified page": "AI rozpoznało kontekst strony",
  "AI context engine skipped part of the page": "Silnik kontekstu pominął część strony",
  "Sensitive form does not match page context": "Formularz wrażliwy nie pasuje do kontekstu",
  "Courier payment request on unofficial context": "Prośba o płatność kurierską poza zaufanym kontekstem",
  "Many popup/overlay-like elements": "Dużo popupów lub nakładek",
  "Many promotional banners": "Dużo banerów promocyjnych",
  "Legal links look visually hidden or tiny": "Linki prawne są mało widoczne",
  "Buttons point to external domains": "Przyciski prowadzą na zewnętrzne domeny",
  "Urgency UI elements detected": "Wykryto elementy pilności w interfejsie",
  "Trust badge without proof": "Odznaka zaufania bez dowodu",
  "Sensitive form is not safely submitted": "Formularz wrażliwy nie jest bezpiecznie wysyłany",
  "External iframes detected": "Wykryto zewnętrzne ramki",
  "Checkout may lead to another domain": "Checkout może prowadzić na inną domenę",
  "Domain shape looks unusual": "Domena wygląda nietypowo",
  "Domain may imitate a known brand": "Domena może podszywać się pod markę",
  "Unusually high external link ratio": "Nietypowo dużo linków zewnętrznych",
  "No obvious reviews/social proof section": "Brak oczywistej sekcji opinii",
  "Review/social proof section detected": "Wykryto sekcję opinii",
  "Repeated review-like text detected": "Powtarzające się opinie",
  "Reviews look generic": "Opinie wyglądają ogólnikowo",
  "Reviews have no visible dates": "Opinie nie mają widocznych dat",
  "Reviews lack identifiable authors": "Opinie nie mają rozpoznawalnych autorów",
  "Trusted-by section has no proof links": "Sekcja zaufania nie ma źródeł",
  "Analyzer skipped part of the page": "Analizator pominął część strony",
  "No forms detected": "Nie wykryto formularzy",
  "Login form detected": "Wykryto formularz logowania",
  "Payment-like fields detected": "Wykryto pola podobne do płatności",
  "Sensitive data fields detected": "Wykryto pola danych wrażliwych",
  "Form lacks nearby privacy explanation": "Formularz nie ma blisko informacji o prywatności",
  "Shop platform detected": "Wykryto silnik sklepu",
  "Possible dropshipping-style offer": "Możliwy model dropshippingowy",
  "Prices detected": "Wykryto ceny",
  "Product flow detected but price is unclear": "Wykryto zakup, ale cena jest niejasna",
  "Deal or discount wording detected": "Wykryto kontekst okazji lub promocji",
  "Extreme discount language detected": "Wykryto bardzo dużą promocję",
  "Urgency pressure detected": "Wykryto presję czasu",
  "Aggressive CTA detected": "Wykryto agresywne wezwanie do działania",
  "Product page has useful purchase information": "Strona produktu ma przydatne informacje",
  "Product information looks incomplete": "Informacje o produkcie są niepełne",
  "Risky payment wording detected": "Wykryto ryzykowny opis płatności",
  "Product page uses heavy hype": "Strona produktu używa mocnego języka sprzedażowego",
  "Suspicious persuasion phrases detected": "Wykryto podejrzane zwroty perswazyjne",
  "Mixed languages detected": "Wykryto mieszanie języków",
  "Many exclamation marks": "Dużo wykrzykników",
  "Excessive uppercase wording": "Nadmierne użycie wielkich liter",
  "Many claims, little evidence": "Dużo obietnic, mało dowodów",
  "Very little content detected": "Wykryto mało treści",
  "Footer contains trust details": "Stopka zawiera dane zaufania",
  "Customer information is easy to verify": "Informacje dla klienta są łatwe do sprawdzenia",
  "Customer information is incomplete": "Informacje dla klienta są niepełne",
  "Portfolio identity signals detected": "Wykryto sygnały tożsamości portfolio",
  "Email address is visible": "Adres e-mail jest widoczny",
  "No email address detected": "Brak widocznego adresu e-mail",
  "Phone number is visible": "Numer telefonu jest widoczny",
  "No phone number detected": "Brak widocznego numeru telefonu",
  "Physical address is visible": "Adres fizyczny jest widoczny",
  "No physical address detected": "Brak widocznego adresu firmy",
  "Company identifier detected": "Wykryto identyfikator firmy",
  "No NIP/VAT/REGON detected": "Brak NIP/VAT/REGON",
  "Footer has weak company details": "Stopka ma słabe dane firmy",
  "Terms/regulations page found": "Wykryto regulamin",
  "Privacy policy found": "Wykryto politykę prywatności",
  "Return/refund policy found": "Wykryto zasady zwrotów",
  "Delivery information found": "Wykryto informacje o dostawie",
  "Terms/regulations page not found": "Nie wykryto regulaminu",
  "Privacy policy not found": "Nie wykryto polityki prywatności",
  "Return/refund policy not found": "Nie wykryto zasad zwrotów",
  "Delivery information not found": "Nie wykryto informacji o dostawie",
  "Wallet recovery phrase requested": "Strona prosi o frazę odzyskiwania portfela",
  "SMS/BLIK code requested on suspicious domain": "Kod SMS/BLIK na podejrzanej domenie",
  "Card data on unknown checkout": "Dane karty na nieznanym checkoutcie",
  "Password form is not protected by HTTPS": "Formularz hasła nie jest chroniony HTTPS",
  "Login form on possible impersonation domain": "Logowanie na domenie podszywającej się",
  "Personal-data form lacks visible privacy policy": "Formularz danych osobowych bez widocznej polityki prywatności",
  "Financial form lacks legal context": "Formularz finansowy bez kontekstu prawnego",
  "Very fresh domain": "Bardzo świeża domena",
  "Fresh domain": "Świeża domena",
  "Established domain": "Domena istnieje od dawna",
  "Domain owner not visible in public data": "Właściciel domeny niewidoczny publicznie",
  "Domain owner visible": "Właściciel domeny widoczny",
  "Registrar information found": "Informacje o rejestratorze",
  "Domain age not checked": "Nie sprawdzono wieku domeny"
};

const TEXT_TRANSLATIONS = {
  "The host exactly matches an official banking/payment domain.": "Host dokładnie pasuje do oficjalnej domeny banku lub płatności.",
  "The host is a subdomain of an official banking/payment domain.": "Host jest subdomeną oficjalnej domeny banku lub płatności.",
  "The domain contains the name of a known bank but is not listed as an official banking domain.": "Domena zawiera nazwę znanego banku, ale nie ma jej na liście oficjalnych domen.",
  "The page looks financial or login-related, but its domain is not in the official banking/payment allowlist.": "Strona wygląda na finansową lub związaną z logowaniem, ale domeny nie ma na oficjalnej liście banków i płatności.",
  "The page looks financial or payment-related, but its domain is not in the official banking/payment allowlist.": "Strona wygląda na finansową lub płatniczą, ale domeny nie ma na oficjalnej liście banków i płatności.",
  "The domain combines a known financial brand with words often used in phishing domains.": "Domena łączy znaną markę finansową ze słowami często używanymi w phishingu.",
  "A bank-like domain uses a TLD often seen in low-trust campaigns.": "Bankopodobna domena używa końcówki często spotykanej w niskozaufanych kampaniach.",
  "A banking/login form sends data to a domain that does not match the official banking domain.": "Formularz bankowy lub logowania wysyła dane na domenę inną niż oficjalna.",
  "The domain uses IDN/punycode, which can be used for homograph attacks.": "Domena używa IDN/punycode, co może służyć do ataków z podobnymi znakami.",
  "This top-level domain is often seen in low-trust campaigns.": "Ta końcówka domeny często pojawia się w niskozaufanych kampaniach.",
  "The domain has many dots, hyphens, long labels or random-looking text.": "Domena ma dużo kropek, myślników, długie fragmenty albo losowo wyglądający tekst.",
  "The domain contains or resembles a known brand, but it is not an official domain for that brand.": "Domena zawiera lub przypomina znaną markę, ale nie jest jej oficjalną domeną.",
  "This page uses HTTPS, but HTTPS alone does not prove the site is legitimate.": "Strona używa HTTPS, ale sama kłódka nie oznacza, że strona jest prawdziwa.",
  "Connection is not secure for sensitive actions.": "Połączenie nie jest bezpieczne dla działań wrażliwych.",
  "The page is not loaded over an encrypted connection.": "Strona nie jest wczytana przez szyfrowane połączenie.",
  "A login, payment or personal-data form appears to submit without HTTPS.": "Formularz logowania, płatności lub danych osobowych może wysyłać dane bez HTTPS.",
  "A login or payment-like link leads to an unencrypted address.": "Link logowania lub płatności prowadzi do nieszyfrowanego adresu.",
  "The page embeds content over HTTP.": "Strona osadza treść przez HTTP.",
  "This HTTPS page loads scripts, styles, images or frames over HTTP.": "Strona HTTPS ładuje skrypty, style, obrazy lub ramki przez HTTP.",
  "This HTTPS page loads lower-risk assets, such as images, over HTTP.": "Strona HTTPS ładuje mniej ryzykowne zasoby, np. obrazy, przez HTTP.",
  "The URL or links contain redirect-like parameters used to send users elsewhere.": "Adres lub linki zawierają parametry przekierowania, które mogą przenosić użytkownika dalej.",
  "Shorteners hide the final destination.": "Skracacze ukrywają końcowy adres.",
  "The page links to a downloadable file type often used to distribute malware.": "Strona linkuje do typu pliku często używanego do dystrybucji złośliwego oprogramowania.",
  "Official platforms often use internal redirect parameters. This is noted but not treated as a major risk.": "Oficjalne platformy często używają wewnętrznych przekierowań. To informacja, nie duże ryzyko.",
  "Some links use parameters commonly seen in redirect chains.": "Niektóre linki używają parametrów typowych dla łańcuchów przekierowań.",
  "A link uses a raw IP address instead of a normal domain.": "Link używa adresu IP zamiast zwykłej domeny.",
  "A payment or checkout-like link leaves the current domain and does not match a known payment provider.": "Link płatności lub checkoutu opuszcza domenę i nie pasuje do znanego operatora płatności.",
  "A link displays one domain but points to another.": "Link pokazuje jedną domenę, ale prowadzi do innej.",
  "The current host matches an official platform allowlist entry.": "Aktualny host pasuje do oficjalnej listy platform.",
  "The official YouTube domain is trusted, but the page content mentions patterns common in giveaways or crypto scams.": "Domena YouTube jest oficjalna, ale treść zawiera wzorce typowe dla giveawayów lub scamów crypto.",
  "GitHub itself is official, but repository releases/downloads should be judged by project trust.": "GitHub jest oficjalny, ale release'y i pliki trzeba oceniać po zaufaniu do projektu.",
  "The page text suggests paying or contacting outside the marketplace.": "Tekst strony sugeruje płatność lub kontakt poza marketplace'em.",
  "The domain is official, but offers, messages and seller behavior still need separate verification.": "Domena jest oficjalna, ale oferty, wiadomości i zachowanie sprzedającego nadal trzeba sprawdzać osobno.",
  "The page uses a Polish scam pattern: a small extra fee for parcel, account or delivery action.": "Strona używa polskiego wzorca scamu: mała dopłata za paczkę, konto albo dostawę.",
  "The page mentions parcel pickup, courier holds or delivery verification in a way common in Polish phishing.": "Strona mówi o odbiorze paczki, wstrzymaniu przesyłki albo weryfikacji dostawy w stylu typowym dla polskiego phishingu.",
  "The page pressures the user to verify an account or avoid account blocking.": "Strona naciska na weryfikację konta albo uniknięcie blokady.",
  "The page asks for a BLIK or SMS code, which is sensitive and often abused in Polish scams.": "Strona prosi o kod BLIK lub SMS, czyli dane wrażliwe często nadużywane w polskich scamach.",
  "The page uses reward/giveaway wording commonly seen in social-engineering campaigns.": "Strona używa języka nagrody lub giveawayu, częstego w kampaniach socjotechnicznych.",
  "The page mentions PESEL, card, CVV, SMS code or banking data outside a clearly trusted context.": "Strona wspomina PESEL, kartę, CVV, kod SMS lub dane bankowe poza jasno zaufanym kontekstem.",
  "The page text uses a protected Polish brand, but the current domain is not official for that brand.": "Tekst strony używa chronionej marki, ale aktualna domena nie jest jej oficjalną domeną.",
  "Local context engine classified the page as Banking or finance.": "Lokalny silnik kontekstu rozpoznał stronę jako bankowość lub finanse.",
  "Local context engine classified the page as Payment flow.": "Lokalny silnik kontekstu rozpoznał stronę jako płatność.",
  "Local context engine classified the page as Login or account.": "Lokalny silnik kontekstu rozpoznał stronę jako logowanie lub konto.",
  "Local context engine classified the page as Marketplace.": "Lokalny silnik kontekstu rozpoznał stronę jako marketplace.",
  "Local context engine classified the page as Courier or parcel.": "Lokalny silnik kontekstu rozpoznał stronę jako kuriera lub przesyłkę.",
  "Local context engine classified the page as Shop or product.": "Lokalny silnik kontekstu rozpoznał stronę jako sklep lub produkt.",
  "Local context engine classified the page as Content or news.": "Lokalny silnik kontekstu rozpoznał stronę jako portal lub treści.",
  "Local context engine classified the page as Portfolio.": "Lokalny silnik kontekstu rozpoznał stronę jako portfolio.",
  "Local context engine classified the page as Web app.": "Lokalny silnik kontekstu rozpoznał stronę jako aplikację webową.",
  "Local context engine classified the page as Business website.": "Lokalny silnik kontekstu rozpoznał stronę jako stronę firmową.",
  "Local context engine classified the page as General website.": "Lokalny silnik kontekstu rozpoznał stronę jako zwykłą stronę.",
  "The local context engine found sensitive data collection that does not fit the page type.": "Lokalny silnik kontekstu wykrył zbieranie wrażliwych danych, które nie pasuje do typu strony.",
  "The page combines parcel/courier wording with payment or verification language outside a trusted context.": "Strona łączy język paczki lub kuriera z płatnością albo weryfikacją poza zaufanym kontekstem.",
  "Aggressive overlays can distract users and hide important details.": "Nachalne nakładki mogą rozpraszać i ukrywać ważne informacje.",
  "Heavy promotion density can be used to pressure quick purchases.": "Duża liczba promocji może wywierać presję szybkiego zakupu.",
  "Important policies should be easy to find.": "Ważne polityki powinny być łatwe do znalezienia.",
  "Some primary-looking buttons navigate away from this domain.": "Niektóre główne przyciski prowadzą poza tę domenę.",
  "Urgency text is visible in the interface.": "W interfejsie widać tekst pilności.",
  "A badge says trusted/verified/secure but does not link to evidence.": "Odznaka mówi trusted/verified/secure, ale nie prowadzi do dowodu.",
  "The current page is loaded over an encrypted connection.": "Strona jest wczytana przez szyfrowane połączenie.",
  "Sensitive data could be exposed or modified in transit.": "Dane wrażliwe mogą zostać przechwycone lub zmienione podczas przesyłania.",
  "A login, checkout or payment form appears to submit outside HTTPS.": "Formularz logowania, checkoutu lub płatności może wysyłać dane poza HTTPS.",
  "Parts of the page are embedded from other domains.": "Części strony są osadzone z innych domen.",
  "A payment or checkout-like link points away from the current domain.": "Link płatności lub checkoutu prowadzi poza aktualną domenę.",
  "The domain resembles a known brand but is not an exact match.": "Domena przypomina znaną markę, ale nie jest dokładnym dopasowaniem.",
  "A large share of links points to other domains.": "Duża część linków prowadzi do innych domen.",
  "No clear review or social proof section was detected.": "Nie wykryto jasnej sekcji opinii lub social proof.",
  "The page appears to contain reviews, testimonials or trust proof.": "Strona wydaje się zawierać opinie, testimonial lub dowody zaufania.",
  "Repeated testimonials can indicate copied or fake social proof.": "Powtarzalne opinie mogą oznaczać skopiowany lub sztuczny social proof.",
  "Several review-like texts are short and lack concrete details.": "Kilka opiniopodobnych tekstów jest krótkich i bez konkretów.",
  "Undated reviews are harder to verify.": "Opinie bez dat trudniej zweryfikować.",
  "Reviews without names or details carry less trust.": "Opinie bez nazwisk lub szczegółów mają mniejszą wartość.",
  "Logos or trust claims should link to real sources or case studies.": "Logotypy lub deklaracje zaufania powinny prowadzić do realnych źródeł albo case studies.",
  "This module hit an unusual page structure and skipped that part instead of failing the scan.": "Moduł trafił na nietypową strukturę strony i pominął tę część zamiast przerywać skan.",
  "No login, checkout or data collection forms were found on this page.": "Nie znaleziono formularzy logowania, checkoutu ani zbierania danych.",
  "A login form is present and appears to submit over HTTPS.": "Formularz logowania jest obecny i wygląda na wysyłany przez HTTPS.",
  "A login form may submit outside HTTPS.": "Formularz logowania może wysyłać dane poza HTTPS.",
  "The form appears to ask for card or payment data.": "Formularz wygląda, jakby prosił o dane karty lub płatności.",
  "The form appears to request sensitive personal identifiers or account data.": "Formularz może prosić o wrażliwe identyfikatory osobowe lub dane konta.",
  "A data collection form should link to privacy information near the submit action.": "Formularz zbierający dane powinien mieć informację o prywatności blisko przycisku wysyłki.",
  "The store appears to use a known e-commerce platform. This alone is not a risk.": "Sklep wygląda, jakby używał znanego silnika e-commerce. To samo w sobie nie jest ryzykiem.",
  "The product page combines several patterns often seen in dropshipping-style stores, but this is not proof by itself.": "Strona produktu łączy kilka wzorców spotykanych w sklepach dropshippingowych, ale to samo w sobie nie jest dowodem.",
  "Some stores resell generic imported products with higher margins, longer delivery or weaker return support.": "Niektóre sklepy odsprzedają generyczne importowane produkty z wyższą marżą, dłuższą dostawą albo słabszą obsługą zwrotów.",
  "Visible prices make the offer easier to verify.": "Widoczne ceny ułatwiają weryfikację oferty.",
  "A shop-like page should make price easy to verify.": "Strona sklepowa powinna jasno pokazywać cenę.",
  "Very large discounts can be legitimate, but they are common in deceptive shops.": "Bardzo duże rabaty mogą być prawdziwe, ale często pojawiają się w oszukańczych sklepach.",
  "Discount wording fits this content/deals context and is not treated as a shopping risk by itself.": "Słownictwo promocyjne pasuje do portalu z okazjami i samo w sobie nie jest ryzykiem zakupowym.",
  "The page uses urgency or scarcity language.": "Strona używa komunikatów pilności lub ograniczonej dostępności.",
  "High-pressure calls to action can push users into fast decisions.": "Nachalne wezwania do działania mogą popychać do szybkich decyzji.",
  "The page includes product detail, images and delivery-related information.": "Strona zawiera opis produktu, obrazy i informacje o dostawie.",
  "A purchase page should include description, photos, delivery and trust details.": "Strona zakupu powinna zawierać opis, zdjęcia, dostawę i dane zaufania.",
  "Direct transfer or unusual payment-only methods reduce buyer protection.": "Przelew bezpośredni lub nietypowe płatności zmniejszają ochronę kupującego.",
  "Lots of exclamation marks can signal pressure-focused selling.": "Dużo wykrzykników może oznaczać sprzedaż opartą na presji.",
  "The page uses phrases often seen in high-pressure or low-trust offers.": "Strona używa fraz typowych dla presji lub ofert niskiego zaufania.",
  "Heavy language mixing can indicate copied or automatically translated content.": "Silne mieszanie języków może oznaczać kopiowaną lub automatycznie tłumaczoną treść.",
  "Overly emotional copy can be used to push quick decisions.": "Zbyt emocjonalny tekst może wymuszać szybkie decyzje.",
  "Too much uppercase text can indicate aggressive marketing.": "Zbyt dużo wielkich liter może oznaczać agresywny marketing.",
  "The page makes broad claims but provides few concrete facts.": "Strona składa duże obietnice, ale daje mało konkretów.",
  "The page is short, so there is less visible context to verify.": "Strona jest krótka, więc jest mniej widocznego kontekstu do weryfikacji.",
  "A thin page gives little information to verify the offer or company.": "Krótka strona daje mało informacji do weryfikacji oferty lub firmy.",
  "The footer appears to contain legal or contact information.": "Stopka wygląda, jakby zawierała dane prawne lub kontaktowe.",
  "Footer or legal pages expose key customer information instead of hiding it.": "Stopka lub podstrony prawne pokazują najważniejsze informacje dla klienta zamiast je ukrywać.",
  "The page appears to include personal/portfolio identity signals.": "Strona zawiera sygnały tożsamości osoby lub portfolio.",
  "A visible email makes support and verification easier.": "Widoczny e-mail ułatwia kontakt i weryfikację.",
  "The page does not expose a clear email address.": "Strona nie pokazuje jasnego adresu e-mail.",
  "A contact/legal path exists, but no clear email address was found in checked content.": "Na stronie są ścieżki kontaktowe lub prawne, ale w sprawdzonej treści nie znaleziono jasnego adresu e-mail.",
  "A visible phone number is a useful trust signal.": "Widoczny numer telefonu jest przydatnym sygnałem zaufania.",
  "The page does not expose a clear phone number.": "Strona nie pokazuje jasnego numeru telefonu.",
  "A physical address makes the company easier to verify.": "Adres fizyczny ułatwia weryfikację firmy.",
  "No obvious company address was found on the scanned page.": "Nie znaleziono oczywistego adresu firmy na skanowanej stronie.",
  "A tax/company identifier can help verify the business.": "Identyfikator podatkowy lub firmowy pomaga zweryfikować biznes.",
  "No clear company registration identifier was found.": "Nie znaleziono jasnego identyfikatora rejestracyjnego firmy.",
  "Legal/company pages were checked, but no clear registration identifier was found.": "Sprawdzono strony prawne lub firmowe, ale nie znaleziono jasnego identyfikatora rejestracyjnego.",
  "A link related to regulamin or terms is present.": "Wykryto link związany z regulaminem lub warunkami.",
  "A link related to privacy policy is present.": "Wykryto link związany z polityką prywatności.",
  "A link related to return policy is present.": "Wykryto link związany ze zwrotami.",
  "A link related to delivery information is present.": "Wykryto link związany z dostawą.",
  "Legal/contact information is not obvious in the footer.": "Dane prawne lub kontaktowe nie są oczywiste w stopce.",
  "Legal or contact information is available through footer/legal pages.": "Dane prawne lub kontaktowe są dostępne przez stopkę albo podstrony prawne.",
  "The scan did not find enough customer-facing policy/contact information in the footer or checked legal pages.": "Skan nie znalazł wystarczającej liczby informacji dla klienta w stopce ani na sprawdzonych podstronach prawnych.",
  "The form appears to request a seed phrase, private key or wallet recovery data.": "Formularz wygląda, jakby prosił o seed phrase, klucz prywatny lub dane odzyskiwania portfela.",
  "The page asks for a one-time code while the domain looks suspicious.": "Strona prosi o kod jednorazowy, a domena wygląda podejrzanie.",
  "The form appears to request card data outside a known checkout provider.": "Formularz prosi o dane karty poza znanym operatorem checkoutu.",
  "A password form appears to submit over an insecure connection.": "Formularz hasła może wysyłać dane przez niezabezpieczone połączenie.",
  "A login form appears on a domain that may imitate a trusted brand.": "Formularz logowania jest na domenie, która może podszywać się pod zaufaną markę.",
  "The form collects personal data, but no visible privacy policy was detected.": "Formularz zbiera dane osobowe, ale nie wykryto widocznej polityki prywatności.",
  "A financial-looking form appears without clear legal/company information nearby.": "Formularz finansowy pojawia się bez jasnych danych prawnych lub firmowych w pobliżu.",
  "Domain registration data was not available in this local scan.": "Dane rejestracji domeny nie były dostępne w tym lokalnym skanie.",
  "The domain appears to have been registered recently.": "Domena wygląda na zarejestrowaną niedawno.",
  "The domain is relatively new, so it deserves a little more verification.": "Domena jest dość nowa, więc warto ją dodatkowo sprawdzić.",
  "The domain has existed for a longer time.": "Domena istnieje od dłuższego czasu.",
  "Public registration data does not clearly expose the domain owner.": "Publiczne dane rejestracyjne nie pokazują jasno właściciela domeny.",
  "Public registration data exposes an organization or registrant name.": "Publiczne dane rejestracyjne pokazują organizację lub rejestrującego.",
  "Public RDAP data includes registrar information.": "Publiczne dane RDAP zawierają informacje o rejestratorze."
};

const RECOMMENDATION_TRANSLATIONS = {
  "Be very careful before logging in or paying on this domain.": "Zachowaj dużą ostrożność przed logowaniem lub płatnością na tej domenie.",
  "Treat this as a risk amplifier, especially near login or payment flows.": "Traktuj to jako czynnik zwiększający ryzyko, szczególnie przy logowaniu lub płatności.",
  "Verify the domain manually before sharing data.": "Ręcznie sprawdź domenę przed podaniem danych.",
  "Do not log in through this address. Open the service from a bookmark or by typing the official domain.": "Nie loguj się przez ten adres. Otwórz usługę z zakładki albo wpisz oficjalną domenę.",
  "Still verify the domain, forms and payment destination.": "Nadal sprawdź domenę, formularze i cel płatności.",
  "Do not enter any sensitive data on this page.": "Nie wpisuj na tej stronie żadnych danych wrażliwych.",
  "Avoid submitting personal data unless the page uses HTTPS.": "Nie wysyłaj danych osobowych, jeśli strona nie używa HTTPS.",
  "Do not submit this form.": "Nie wysyłaj tego formularza.",
  "Do not use this link for login or payment.": "Nie używaj tego linku do logowania ani płatności.",
  "Avoid interacting with embedded login or payment frames.": "Unikaj interakcji z osadzonymi ramkami logowania lub płatności.",
  "Do not trust sensitive actions until insecure resources are removed.": "Nie ufaj działaniom wrażliwym, dopóki niezabezpieczone zasoby nie zostaną usunięte.",
  "This is worth fixing by the site owner, but it is not a strong fraud signal by itself.": "Właściciel strony powinien to poprawić, ale samo w sobie nie jest to mocny sygnał oszustwa.",
  "Be cautious with external destinations, but this signal alone is not a major risk here.": "Uważaj na zewnętrzne cele, ale sam ten sygnał nie jest tutaj dużym ryzykiem.",
  "Still evaluate user-generated links, downloads and checkout links separately.": "Nadal oceniaj osobno linki użytkowników, pobrania i checkouty.",
  "Do not trust external links or wallet/payment instructions from the description/comments.": "Nie ufaj zewnętrznym linkom ani instrukcjom portfela/płatności z opisu lub komentarzy.",
  "Verify repository owner, stars, release history and checksums before running downloads.": "Sprawdź właściciela repozytorium, historię wydań i sumy kontrolne przed uruchomieniem plików.",
  "Keep payment and messages inside the marketplace.": "Zostaw płatność i wiadomości wewnątrz marketplace'u.",
  "Keep payment and messages inside the marketplace. Do not send BLIK codes or direct transfers to private sellers.": "Zostaw płatność i wiadomości w marketplace’ie. Nie wysyłaj kodów BLIK ani przelewów bezpośrednich prywatnym sprzedającym.",
  "Keep payment and messages inside the platform. Do not send BLIK codes, direct transfers or courier fees outside the platform rules.": "Zostaw płatność i wiadomości w platformie. Nie wysyłaj kodów BLIK, przelewów bezpośrednich ani dopłat do kuriera poza zasadami platformy.",
  "Do not use shortened links for login or payment.": "Nie używaj skróconych linków do logowania ani płatności.",
  "Expand and verify shortened links before clicking.": "Rozwiń i sprawdź skrócony link przed kliknięciem.",
  "Download only from official vendors and verify release authors.": "Pobieraj tylko od oficjalnych dostawców i sprawdzaj autorów wydań.",
  "Only worry if the redirect sends you to an unfamiliar external domain.": "Martw się głównie wtedy, gdy przekierowanie prowadzi na nieznaną zewnętrzną domenę.",
  "Avoid login, payment or download actions through raw IP links.": "Unikaj logowania, płatności i pobierania przez linki z surowym adresem IP.",
  "Verify the destination domain before paying.": "Sprawdź domenę docelową przed płatnością.",
  "Hover or copy links before trusting displayed text.": "Najedź lub skopiuj link, zanim zaufasz wyświetlonemu tekstowi.",
  "Still verify HTTPS and avoid clicking login links from messages.": "Nadal sprawdź HTTPS i unikaj klikania linków logowania z wiadomości.",
  "Do not enter credentials or payment details unless you opened the service manually and verified the address.": "Nie wpisuj danych logowania ani płatności, jeśli nie otworzyłeś usługi ręcznie i nie sprawdziłeś adresu.",
  "Do not enter payment, banking or one-time code details unless you opened the service manually and verified the address.": "Nie wpisuj danych płatności, bankowości ani kodów jednorazowych, jeśli nie otworzyłeś usługi ręcznie i nie sprawdziłeś adresu.",
  "Open the bank by typing its official address manually.": "Otwórz bank, wpisując jego oficjalny adres ręcznie.",
  "Do not use this domain for banking or payment actions.": "Nie używaj tej domeny do bankowości ani płatności.",
  "Still verify that the details are complete and consistent.": "Nadal sprawdź, czy dane są kompletne i spójne.",
  "For a portfolio, verify external profile links rather than company registration data.": "Dla portfolio sprawdzaj raczej linki do profili niż dane rejestrowe firmy.",
  "Open it and check whether it contains real, complete information.": "Otwórz to i sprawdź, czy zawiera prawdziwe, kompletne informacje.",
  "Use these visible policy links to verify details before purchase or account actions.": "Użyj widocznych linków do polityk, żeby sprawdzić szczegóły przed zakupem lub działaniami na koncie.",
  "Check whether this detail matches the legal identity of the business.": "Sprawdź, czy ta informacja pasuje do prawnej tożsamości firmy.",
  "Look for a real support email before buying or sharing data.": "Przed zakupem lub podaniem danych poszukaj realnego adresu e-mail do obsługi.",
  "Check whether another contact channel is available and responsive.": "Sprawdź, czy dostępny jest inny kanał kontaktu i czy działa.",
  "Verify the seller identity before buying.": "Zweryfikuj sprzedawcę przed zakupem.",
  "For stores, check whether the company registration details are available in the footer or legal pages.": "W sklepach sprawdź, czy dane rejestrowe firmy są w stopce albo na stronach prawnych.",
  "Find privacy policy before buying or sharing data.": "Znajdź politykę prywatności przed zakupem lub podaniem danych.",
  "Find return policy before buying or sharing data.": "Znajdź zasady zwrotów przed zakupem.",
  "Find delivery information before buying or sharing data.": "Znajdź informacje o dostawie przed zakupem.",
  "Find regulamin or terms before buying or sharing data.": "Znajdź regulamin przed zakupem lub podaniem danych.",
  "A trustworthy store should make company details easy to find.": "Wiarygodny sklep powinien ułatwiać znalezienie danych firmy.",
  "Do not buy until contact, terms, privacy, returns and delivery information are clear.": "Nie kupuj, dopóki kontakt, regulamin, prywatność, zwroty i dostawa nie są jasne.",
  "Verify claims using sources outside this website.": "Zweryfikuj twierdzenia w źródłach poza tą stroną.",
  "Check whether the company details and policies are written consistently.": "Sprawdź, czy dane firmy i polityki są napisane spójnie.",
  "Look for factual proof, not only excitement.": "Szukaj faktów, nie tylko emocjonalnych haseł.",
  "Do not let urgency copy replace verification.": "Nie pozwól, żeby presja czasu zastąpiła weryfikację.",
  "Look for independent proof: reviews, company data, certificates or real examples.": "Szukaj niezależnych dowodów: opinii, danych firmy, certyfikatów lub realnych przykładów.",
  "Check external links or profile references if you need more context.": "Sprawdź zewnętrzne linki lub profile, jeśli potrzebujesz więcej kontekstu.",
  "Be careful if a purchase or login is requested without clear context.": "Uważaj, jeśli zakup lub logowanie pojawia się bez jasnego kontekstu.",
  "Risk from forms is low on this page, but links may still lead to forms elsewhere.": "Ryzyko formularzy na tej stronie jest niskie, ale linki mogą prowadzić do formularzy gdzie indziej.",
  "Verify the domain before entering a password.": "Sprawdź domenę przed wpisaniem hasła.",
  "Do not enter a password here.": "Nie wpisuj tutaj hasła.",
  "Only enter payment data on trusted checkout providers and verified domains.": "Wpisuj dane płatności tylko u zaufanych operatorów checkoutu i na zweryfikowanych domenach.",
  "Question why this data is needed and verify privacy/legal information first.": "Zastanów się, po co te dane są potrzebne, i najpierw sprawdź informacje o prywatności oraz dane prawne.",
  "Before submitting, find how your data will be used.": "Przed wysłaniem sprawdź, jak Twoje dane będą używane.",
  "Treat the platform as technical context, not proof of safety or fraud.": "Traktuj silnik sklepu jako kontekst techniczny, a nie dowód bezpieczeństwa lub oszustwa.",
  "Compare the product name, image and final price on large marketplaces such as AliExpress or Temu before buying.": "Przed zakupem porównaj nazwę, zdjęcie i cenę końcową produktu na dużych marketplace’ach, np. AliExpress lub Temu.",
  "Compare total price, delivery and return conditions before buying.": "Porównaj cenę całkowitą, dostawę i warunki zwrotu przed zakupem.",
  "Do not proceed until the final price and delivery costs are clear.": "Nie idź dalej, dopóki cena końcowa i koszty dostawy nie są jasne.",
  "Verify price history, seller identity and return policy before buying.": "Sprawdź historię ceny, sprzedawcę i zasady zwrotu przed zakupem.",
  "Review the offer calmly and check return/payment terms first.": "Spokojnie przejrzyj ofertę i najpierw sprawdź zwroty oraz płatność.",
  "Still check seller identity and return rules before paying.": "Nadal sprawdź sprzedawcę i zasady zwrotu przed płatnością.",
  "Avoid buying until you can verify product details, delivery and seller policies.": "Unikaj zakupu, dopóki nie zweryfikujesz produktu, dostawy i zasad sprzedawcy.",
  "Prefer trusted payment processors with buyer protection.": "Wybieraj zaufanych operatorów płatności z ochroną kupującego.",
  "Treat emotional selling as a reason to verify facts more carefully.": "Traktuj emocjonalną sprzedaż jako powód do dokładniejszej weryfikacji.",
  "Search for reviews outside the site before trusting these testimonials.": "Sprawdź opinie poza tą stroną, zanim im zaufasz.",
  "If you leave this portal to buy something, verify the destination store separately.": "Jeśli przechodzisz z tego portalu do zakupu, sprawdź osobno sklep docelowy.",
  "For expensive purchases or login pages, verify the domain outside the website.": "Przy drogich zakupach albo logowaniu zweryfikuj domenę poza tą stroną.",
  "Be extra careful with payments, logins and personal data on newly registered domains.": "Zachowaj dodatkową ostrożność z płatnościami, logowaniem i danymi osobowymi na nowych domenach.",
  "Look for independent reviews and matching company details before trusting the site.": "Przed zaufaniem stronie poszukaj niezależnych opinii i zgodnych danych firmy.",
  "Check whether the website itself clearly shows legal company details.": "Sprawdź, czy sama strona jasno pokazuje dane prawne firmy.",
  "Compare this owner with the company details shown on the website.": "Porównaj tego właściciela z danymi firmy pokazanymi na stronie.",
  "Use this only as supporting context, not as a safety guarantee.": "Traktuj to tylko jako kontekst pomocniczy, nie jako gwarancję bezpieczeństwa.",
  "Check whether the reviews contain dates, details and believable variety.": "Sprawdź, czy opinie mają daty, szczegóły i wiarygodną różnorodność.",
  "Look for reviews with dates, product details and verifiable authors.": "Szukaj opinii z datami, szczegółami produktu i możliwymi do sprawdzenia autorami.",
  "Give more trust to dated, specific and externally verifiable reviews.": "Bardziej ufaj opiniom z datą, konkretami i zewnętrzną weryfikacją.",
  "Do not rely only on anonymous testimonials.": "Nie opieraj się wyłącznie na anonimowych opiniach.",
  "Verify whether the claimed customers or partners are real.": "Sprawdź, czy wskazani klienci lub partnerzy są prawdziwi."
  ,
  "Do not pay small surcharge links from messages. Open the courier, bank or marketplace manually.": "Nie opłacaj małych dopłat z linków w wiadomościach. Otwórz kuriera, bank albo marketplace ręcznie.",
  "Track parcels only from the official courier app or by typing the courier domain manually.": "Śledź paczki tylko w oficjalnej aplikacji kuriera albo po ręcznym wpisaniu domeny.",
  "Do not log in from this page. Open the service manually and check notifications inside the account.": "Nie loguj się z tej strony. Otwórz usługę ręcznie i sprawdź powiadomienia wewnątrz konta.",
  "Never give BLIK or SMS codes outside a verified payment flow that you opened yourself.": "Nigdy nie podawaj kodów BLIK ani SMS poza zweryfikowaną płatnością, którą otworzyłeś samodzielnie.",
  "Verify promotions from the brand's official app or website before entering data.": "Zweryfikuj promocję w oficjalnej aplikacji lub na stronie marki przed wpisaniem danych.",
  "Do not submit PESEL, card, CVV, SMS/BLIK or banking details until the operator is verified.": "Nie podawaj PESEL, karty, CVV, SMS/BLIK ani danych bankowych, dopóki operator nie jest zweryfikowany.",
  "Open the service from the official domain or app before logging in, paying or sharing data.": "Otwórz usługę z oficjalnej domeny lub aplikacji przed logowaniem, płatnością albo podaniem danych.",
  "Use this context to interpret risk signals, not as a standalone safety guarantee.": "Używaj tego kontekstu do interpretacji ryzyk, a nie jako samodzielnej gwarancji bezpieczeństwa.",
  "Use the score, but manually verify the page type if it looks wrong.": "Użyj wyniku, ale ręcznie zweryfikuj typ strony, jeśli wygląda błędnie.",
  "Do not submit sensitive data until the domain and purpose are verified.": "Nie wysyłaj danych wrażliwych, dopóki domena i cel formularza nie są zweryfikowane.",
  "Do not pay from this page. Open the courier app or official website manually.": "Nie płać z tej strony. Otwórz aplikację kuriera albo oficjalną stronę ręcznie."
};

const EVIDENCE_TRANSLATIONS = {
  "No email found": "Nie znaleziono adresu e-mail",
  "No phone found": "Nie znaleziono numeru telefonu",
  "No address found": "Nie znaleziono adresu firmy",
  "No identifier found": "Nie znaleziono identyfikatora firmy",
  "No obvious price found": "Nie znaleziono jasnej ceny",
  "Missing privacy policy": "Brakuje polityki prywatności",
  "Missing return policy": "Brakuje zasad zwrotów",
  "Missing delivery information": "Brakuje informacji o dostawie",
  "Missing regulamin or terms": "Brakuje regulaminu",
  "RDAP not available": "RDAP niedostępny",
  "RDAP timeout": "Przekroczono czas odpowiedzi RDAP",
  "Unsupported host": "Nieobsługiwany host",
  "0 forms": "0 formularzy",
  "release/download link detected": "wykryto link do wydania lub pobrania",
  "Direct/unusual payment wording": "bezpośrednia lub nietypowa forma płatności",
  "outside-platform payment/contact wording": "sformułowania o płatności lub kontakcie poza platformą",
  "giveaway/crypto/social contact wording": "sformułowania o giveawayu, krypto lub kontakcie poza platformą",
  "official marketplace": "oficjalny marketplace",
  "Visible footer/legal links and checked policy pages": "widoczne linki w stopce, linki prawne i sprawdzone podstrony",
  "shop engine:": "silnik sklepu:",
  "very large discount or promo wording": "bardzo duża promocja lub język rabatowy",
  "urgency or scarcity wording": "presja czasu lub ograniczonej dostępności",
  "long, imported or overseas delivery wording": "długi albo zagraniczny czas dostawy",
  "mentions large Chinese marketplaces or suppliers": "wzmianki o dużych chińskich marketplace’ach lub dostawcach",
  "generic viral-product wording": "generyczny język produktu viralowego",
  "worldwide/free-shipping import pattern": "wzorzec darmowej globalnej wysyłki",
  "generic or no-brand product wording": "generyczny produkt albo brak marki",
  "GitHub/LinkedIn/project-related text detected": "wykryto tekst związany z GitHubem, LinkedInem lub projektami",
  "No review markers found": "Nie znaleziono oznak opinii",
  "No date markers found in review snippets": "Nie znaleziono dat w fragmentach opinii",
  "No clear author markers found": "Nie znaleziono jasnych danych autorów opinii",
  "Unknown analyzer error": "Nieznany błąd analizatora",
  "No data found in checked trust pages.": "Nie znaleziono danych także na sprawdzonych podstronach.",
  "small surcharge wording": "tekst o małej dopłacie",
  "parcel/courier wording": "tekst o paczce lub kurierze",
  "account blocking wording": "tekst o blokadzie konta",
  "BLIK/SMS code wording": "tekst o kodzie BLIK/SMS",
  "prize/giveaway wording": "tekst o nagrodzie lub giveawayu",
  "sensitive data wording": "tekst o danych wrażliwych",
  "courier + payment wording": "kurier + płatność",
  "visible text and DOM structure": "widoczny tekst i struktura DOM",
  "sensitive form fields": "wrażliwe pola formularza",
  "context engine fallback": "awaryjna klasyfikacja kontekstu"
};

export function translateTitlePl(title = "") {
  const value = String(title || "");
  if (TITLE_TRANSLATIONS[value]) return TITLE_TRANSLATIONS[value];
  if (/ official domain$/.test(value)) return value.replace(" official domain", " - oficjalna domena");
  if (/ found$/.test(value)) return value.replace(" found", " wykryto");
  if (/ not found$/.test(value)) return value.replace(" not found", " nie wykryto");
  return value;
}

export function translateTextPl(text = "") {
  const value = String(text || "");
  return TEXT_TRANSLATIONS[value] || RECOMMENDATION_TRANSLATIONS[value] || value;
}

export function translateEvidencePl(evidence = "") {
  const value = String(evidence ?? "");
  if (!value) return "";
  if (EVIDENCE_TRANSLATIONS[value]) return EVIDENCE_TRANSLATIONS[value];
  if (/^\d+\s+forms$/i.test(value)) return value.replace(/forms/i, "formularzy");
  if (/^Checked trust pages:\s*/i.test(value)) return value.replace(/^Checked trust pages:\s*/i, "Sprawdzono podstrony: ");
  if (/^Found:\s*/i.test(value)) return value
    .replace(/^Found:\s*/i, "Znaleziono: ")
    .replace("Visible footer/legal links and checked policy pages", "widoczne linki w stopce, linki prawne i sprawdzone podstrony");
  if (/^Missing:\s*/i.test(value)) return value.replace(/^Missing:\s*/i, "Brakuje: ");
  if (/^\d+\s+days old$/i.test(value)) return value.replace(/days old/i, "dni");
  if (/^\d+\s+year\(s\) old$/i.test(value)) return value.replace(/year\(s\) old/i, "lat");
  if (/about\s+\d+\s+year\(s\) old$/i.test(value)) return value.replace(/about/i, "około").replace(/year\(s\) old/i, "lat");
  if (/^\d+%\s+external links$/i.test(value)) return value.replace(/external links/i, "linków zewnętrznych");
  if (/^\d+\s+exclamation marks$/i.test(value)) return value.replace(/exclamation marks/i, "wykrzykników");
  if (/^\d+\s+non-space characters$/i.test(value)) return value.replace(/non-space characters/i, "znaków bez spacji");
  if (/^\d+\s+generic review snippets$/i.test(value)) return value.replace(/generic review snippets/i, "ogólnikowych fragmentów opinii");
  if (/^\d+\s+claim words,\s+\d+\s+concrete proof markers$/i.test(value)) {
    return value
      .replace(/claim words/i, "słów obietnic")
      .replace(/concrete proof markers/i, "konkretnych dowodów");
  }
  if (/^Polish markers:\s*\d+,\s*English markers:\s*\d+$/i.test(value)) {
    return value.replace("Polish markers:", "polskie markery:").replace("English markers:", "angielskie markery:");
  }
  if (/^\d+\s+images, delivery info detected$/i.test(value)) {
    return value.replace(/images, delivery info detected/i, "obrazów, wykryto informacje o dostawie");
  }
  if (/^description=(true|false), images=(true|false), delivery=(true|false), reviews=(true|false)$/i.test(value)) {
    return value
      .replace("description=", "opis=")
      .replace("images=", "zdjęcia=")
      .replace("delivery=", "dostawa=")
      .replace("reviews=", "opinie=")
      .replaceAll("true", "tak")
      .replaceAll("false", "nie");
  }
  if (/^Missing /i.test(value)) return value.replace(/^Missing /i, "Brakuje ");
  if (/^No .+ found$/i.test(value)) return value.replace(/^No /i, "Nie znaleziono ").replace(/ found$/i, "");
  let translated = value;
  for (const [source, target] of Object.entries(EVIDENCE_TRANSLATIONS).sort((a, b) => b[0].length - a[0].length)) {
    translated = translated.split(source).join(target);
  }
  return translated;
}

export function translateFreeTextPl(text = "") {
  const value = String(text || "");
  if (!value) return "";

  const exact = translateTextPl(translateTitlePl(translateEvidencePl(value)));
  if (exact !== value) return exact;

  const separatorIndex = value.indexOf(": ");
  if (separatorIndex > 0) {
    const title = value.slice(0, separatorIndex);
    const detail = value.slice(separatorIndex + 2);
    return `${translateTitlePl(title)}: ${translateTextPl(translateEvidencePl(detail))}`;
  }

  let translated = value;
  const replacements = { ...TITLE_TRANSLATIONS, ...TEXT_TRANSLATIONS, ...RECOMMENDATION_TRANSLATIONS, ...EVIDENCE_TRANSLATIONS };
  for (const [source, target] of Object.entries(replacements).sort((a, b) => b[0].length - a[0].length)) {
    translated = translated.split(source).join(target);
  }
  return translated;
}
