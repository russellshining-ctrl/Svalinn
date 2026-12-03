"""Independent UI strings; stable codes and evidence never change with language."""
KEYS = "name inbox language refresh approve reject cancel review select empty loading ask_yes ask_no ready offline denied stale expired failure uncertain approved rejected file target".split()
DATA = {
    "en": "English|Approval inbox|Language|Refresh|Approve|Reject|Cancel|Proposal details|Select a proposal to review.|No pending proposals.|Loading…|Approve quarantine of this file?|Reject this proposal and leave the file in place?|Pending proposals|Cannot connect to the agent.|Access denied or unsafe endpoint.|Proposal or target has changed. Refresh the list.|The proposal has expired.|Could not verify the response.|Outcome unverified. Refresh before taking further action.|Proposal approved.|Proposal rejected.|File detection|File",
    "zh-Hant": "繁體中文|待審提案|語言|重新整理|核准|拒絕|取消|提案詳情|選取一項提案以檢視內容。|目前沒有待審提案。|載入中…|核准隔離這個檔案？|拒絕此提案並保留原檔？|待審提案數|無法連線至代理程式。|存取遭拒或端點不安全。|提案或目標已變更，請重新整理。|提案已過期。|無法驗證回應。|未能確認結果，請先重新整理再操作。|已核准提案。|已拒絕提案。|檔案偵測|檔案",
    "zh-Hans": "简体中文|待审提案|语言|刷新|批准|拒绝|取消|提案详情|请选择要查看的提案。|没有待审提案。|加载中…|批准隔离此文件？|拒绝此提案并保留原文件？|待审提案数|无法连接到代理程序。|访问被拒绝或端点不安全。|提案或目标已变更，请刷新。|提案已过期。|无法验证响应。|结果未确认，请先刷新再操作。|提案已批准。|提案已拒绝。|文件检测|文件",
    "ja": "日本語|承認待ち一覧|言語|更新|承認|却下|キャンセル|申請の詳細|確認する申請を選択してください。|承認待ちの申請はありません。|読み込み中…|このファイルの隔離を承認しますか？|申請を却下してファイルを残しますか？|承認待ちの件数|エージェントに接続できません。|アクセス拒否または安全でない接続先です。|申請または対象が変更されました。更新してください。|申請の期限が切れました。|応答を検証できません。|結果は未確認です。操作の前に更新してください。|申請を承認しました。|申請を却下しました。|ファイル検出|ファイル",
    "ko": "한국어|승인 대기함|언어|새로 고침|승인|거부|취소|제안 상세 정보|검토할 제안을 선택하세요.|대기 중인 제안이 없습니다.|불러오는 중…|이 파일의 격리를 승인할까요?|제안을 거부하고 파일을 그대로 둘까요?|대기 중인 제안|에이전트에 연결할 수 없습니다.|접근이 거부되었거나 안전하지 않은 엔드포인트입니다.|제안이나 대상이 변경되었습니다. 새로 고침하세요.|제안이 만료되었습니다.|응답을 확인할 수 없습니다.|결과가 확인되지 않았습니다. 먼저 새로 고침하세요.|제안을 승인했습니다.|제안을 거부했습니다.|파일 탐지|파일",
    "de": "Deutsch|Offene Anträge|Sprache|Aktualisieren|Genehmigen|Ablehnen|Abbrechen|Antragsdetails|Wählen Sie einen Antrag aus.|Keine offenen Anträge.|Wird geladen…|Diese Datei unter Quarantäne stellen?|Antrag ablehnen und Datei unverändert lassen?|Offene Anträge|Agent nicht erreichbar.|Zugriff verweigert oder unsicherer Endpunkt.|Antrag oder Ziel geändert. Liste aktualisieren.|Antrag abgelaufen.|Antwort nicht verifizierbar.|Ergebnis unbestätigt. Bitte zuerst aktualisieren.|Antrag genehmigt.|Antrag abgelehnt.|Dateierkennung|Datei",
    "fr": "Français|Demandes en attente|Langue|Actualiser|Approuver|Refuser|Annuler|Détails de la demande|Sélectionnez une demande à examiner.|Aucune demande en attente.|Chargement…|Autoriser la mise en quarantaine de ce fichier ?|Refuser la demande et laisser le fichier en place ?|Demandes en attente|Agent inaccessible.|Accès refusé ou point de connexion non sécurisé.|La demande ou la cible a changé. Actualisez la liste.|La demande a expiré.|Réponse non vérifiable.|Résultat non confirmé. Actualisez avant de continuer.|Demande approuvée.|Demande refusée.|Détection de fichier|Fichier",
    "es": "Español|Solicitudes pendientes|Idioma|Actualizar|Aprobar|Rechazar|Cancelar|Detalles de la solicitud|Seleccione una solicitud para revisarla.|No hay solicitudes pendientes.|Cargando…|¿Aprobar la cuarentena de este archivo?|¿Rechazar la solicitud y dejar el archivo en su lugar?|Solicitudes pendientes|No se puede conectar con el agente.|Acceso denegado o conexión insegura.|La solicitud o el destino ha cambiado. Actualice la lista.|La solicitud ha caducado.|No se pudo verificar la respuesta.|Resultado sin confirmar. Actualice antes de continuar.|Solicitud aprobada.|Solicitud rechazada.|Detección de archivo|Archivo",
    "it": "Italiano|Richieste in attesa|Lingua|Aggiorna|Approva|Rifiuta|Annulla|Dettagli della richiesta|Seleziona una richiesta da esaminare.|Nessuna richiesta in attesa.|Caricamento…|Approvare la quarantena di questo file?|Rifiutare la richiesta lasciando il file al suo posto?|Richieste in attesa|Impossibile connettersi all’agente.|Accesso negato o endpoint non sicuro.|Richiesta o destinazione modificata. Aggiorna l’elenco.|La richiesta è scaduta.|Impossibile verificare la risposta.|Esito non confermato. Aggiorna prima di continuare.|Richiesta approvata.|Richiesta rifiutata.|Rilevamento file|File",
    "pt-BR": "Português (Brasil)|Solicitações pendentes|Idioma|Atualizar|Aprovar|Rejeitar|Cancelar|Detalhes da solicitação|Selecione uma solicitação para analisar.|Nenhuma solicitação pendente.|Carregando…|Aprovar a quarentena deste arquivo?|Rejeitar a solicitação e manter o arquivo no lugar?|Solicitações pendentes|Não foi possível conectar ao agente.|Acesso negado ou conexão insegura.|A solicitação ou o alvo mudou. Atualize a lista.|A solicitação expirou.|Não foi possível verificar a resposta.|Resultado não confirmado. Atualize antes de continuar.|Solicitação aprovada.|Solicitação rejeitada.|Detecção de arquivo|Arquivo",
    "nl": "Nederlands|Openstaande verzoeken|Taal|Vernieuwen|Goedkeuren|Afwijzen|Annuleren|Verzoekdetails|Selecteer een verzoek om te bekijken.|Geen openstaande verzoeken.|Laden…|Dit bestand in quarantaine plaatsen?|Verzoek afwijzen en het bestand laten staan?|Openstaande verzoeken|Kan de agent niet bereiken.|Toegang geweigerd of onveilig eindpunt.|Verzoek of doel is gewijzigd. Vernieuw de lijst.|Het verzoek is verlopen.|Antwoord kan niet worden geverifieerd.|Resultaat niet bevestigd. Vernieuw eerst de lijst.|Verzoek goedgekeurd.|Verzoek afgewezen.|Bestandsdetectie|Bestand",
    "pl": "Polski|Oczekujące wnioski|Język|Odśwież|Zatwierdź|Odrzuć|Anuluj|Szczegóły wniosku|Wybierz wniosek do sprawdzenia.|Brak oczekujących wniosków.|Wczytywanie…|Zatwierdzić kwarantannę tego pliku?|Odrzucić wniosek i pozostawić plik na miejscu?|Oczekujące wnioski|Nie można połączyć się z agentem.|Odmowa dostępu lub niezabezpieczony punkt końcowy.|Wniosek lub cel uległ zmianie. Odśwież listę.|Wniosek wygasł.|Nie można zweryfikować odpowiedzi.|Wynik niepotwierdzony. Najpierw odśwież listę.|Wniosek zatwierdzony.|Wniosek odrzucony.|Wykrycie pliku|Plik",
    "sv": "Svenska|Väntande förslag|Språk|Uppdatera|Godkänn|Avvisa|Avbryt|Förslagsdetaljer|Välj ett förslag att granska.|Inga väntande förslag.|Läser in…|Godkänn att filen sätts i karantän?|Avvisa förslaget och lämna filen på plats?|Väntande förslag|Kan inte ansluta till agenten.|Åtkomst nekad eller osäker anslutningspunkt.|Förslaget eller målet har ändrats. Uppdatera listan.|Förslaget har löpt ut.|Svaret kunde inte verifieras.|Resultatet är obekräftat. Uppdatera först.|Förslaget har godkänts.|Förslaget har avvisats.|Fildetektering|Fil",
    "tr": "Türkçe|Bekleyen öneriler|Dil|Yenile|Onayla|Reddet|İptal|Öneri ayrıntıları|İncelemek için bir öneri seçin.|Bekleyen öneri yok.|Yükleniyor…|Bu dosyanın karantinaya alınmasını onaylıyor musunuz?|Öneri reddedilsin ve dosya yerinde kalsın mı?|Bekleyen öneriler|Aracıya bağlanılamıyor.|Erişim reddedildi veya uç nokta güvenli değil.|Öneri veya hedef değişti. Listeyi yenileyin.|Önerinin süresi doldu.|Yanıt doğrulanamadı.|Sonuç doğrulanmadı. Önce listeyi yenileyin.|Öneri onaylandı.|Öneri reddedildi.|Dosya algılama|Dosya",
    "uk": "Українська|Запити на розгляд|Мова|Оновити|Схвалити|Відхилити|Скасувати|Деталі запиту|Виберіть запит для перегляду.|Немає запитів на розгляд.|Завантаження…|Схвалити переміщення файлу до карантину?|Відхилити запит і залишити файл на місці?|Запити на розгляд|Не вдалося підключитися до агента.|Доступ заборонено або з’єднання небезпечне.|Запит або ціль змінилися. Оновіть список.|Термін дії запиту минув.|Не вдалося перевірити відповідь.|Результат не підтверджено. Спочатку оновіть список.|Запит схвалено.|Запит відхилено.|Виявлення файлу|Файл",
    "id": "Bahasa Indonesia|Permintaan tertunda|Bahasa|Muat ulang|Setujui|Tolak|Batal|Detail permintaan|Pilih permintaan untuk ditinjau.|Tidak ada permintaan tertunda.|Memuat…|Setujui karantina berkas ini?|Tolak permintaan dan biarkan berkas di tempatnya?|Permintaan tertunda|Tidak dapat terhubung ke agen.|Akses ditolak atau titik akhir tidak aman.|Permintaan atau sasaran berubah. Muat ulang daftar.|Permintaan telah kedaluwarsa.|Respons tidak dapat diverifikasi.|Hasil belum terkonfirmasi. Muat ulang sebelum melanjutkan.|Permintaan disetujui.|Permintaan ditolak.|Deteksi berkas|Berkas",
}
CAT = {lang: dict(zip(KEYS, row.split("|"), strict=True)) for lang, row in DATA.items()}
RISK_KEYS = "risk_title risk choice_title move move_effect keep keep_effect unsupported".split()
REVIEW = {
    "zh-Hant": (
        "這個檔案有什麼風險？",
        "掃描時，這個檔案觸發了警報，但這份提案沒有列出觸發原因。如果它有害，開啟或執行它可能會損害你的資料。光憑這個警報，不能判定它是病毒，也不能判定它已經執行。",
        "為什麼要你決定？",
        "移至隔離區",
        "隔離會把檔案移出原本的位置，避免有人在原處開啟它。需要這個檔案的程式也可能暫時無法使用，所以不會自動隔離。",
        "保留原檔",
        "拒絕這次隔離，檔案會留在原處。這不代表它安全；不確定來源時，先不要開啟，向提供者或 IT 人員核實。",
        "這份提案沒有足夠資料說明風險，無法在這裡處置。",
    ),
    "en": (
        "What is the risk?",
        "This file triggered a security alert during a scan. It may be harmful, but an alert does not prove it is malware or that it ran. The proposal does not say exactly what triggered the alert. If it is harmful, opening or running it could put your files or device at risk.",
        "Why is this your decision?",
        "Move to quarantine",
        "Quarantine moves the file so it cannot be opened from its original location. Apps that rely on it may stop working, so it is not moved automatically.",
        "Keep the file",
        "Declining leaves the file in place. That does not mean it is safe. If its source is unclear, do not open it yet; check with the sender or IT.",
        "There is not enough information to explain this risk. No action is available here.",
    ),
    "zh-Hans": (
        "这个文件有什么风险？",
        "扫描时，这个文件触发了安全警报。它可能有害，但警报不能证明它是病毒，也不表示它已经运行。此申请未列出触发警报的具体原因。如果它确实有害，打开或运行它可能会损害设备上的数据。",
        "为什么需要你来决定？",
        "移至隔离区",
        "隔离会将文件移出原位置，避免有人从那里打开它。依赖该文件的程序也可能暂时无法使用，因此不会自动隔离。",
        "保留原文件",
        "拒绝此次隔离后，文件会留在原处。这不代表它安全；不确定来源时，先不要打开，向提供者或 IT 人员核实。",
        "此申请缺少说明风险所需的信息，无法在这里处理。",
    ),
    "ja": (
        "何が心配ですか？",
        "スキャンでこのファイルに警告が出ました。有害な可能性はありますが、マルウェアと確定したわけでも、実行されたという意味でもありません。警告の詳しい理由は申請に含まれていません。有害な場合、開いたり実行したりすると端末のデータに被害が及ぶおそれがあります。",
        "なぜ確認が必要ですか？",
        "隔離する",
        "隔離すると元の場所からは開けなくなります。このファイルを使うアプリも動かなくなる可能性があるため、自動では移動しません。",
        "元の場所に残す",
        "今回は隔離しません。安全という意味ではありません。入手元が不明なら開かず、提供元や IT 担当者に確認してください。",
        "リスクを説明する情報が不足しています。ここでは操作できません。",
    ),
    "ko": (
        "어떤 위험이 있나요?",
        "검사 중 이 파일에서 보안 경고가 발생했습니다. 유해할 수 있지만 악성 파일로 확인되었거나 이미 실행되었다는 뜻은 아닙니다. 제안에는 정확한 경고 원인이 없습니다. 실제로 유해하다면 열거나 실행할 때 기기의 데이터가 손상될 수 있습니다.",
        "왜 직접 결정해야 하나요?",
        "격리하기",
        "격리하면 원래 위치에서 파일을 열 수 없습니다. 이 파일이 필요한 앱도 작동하지 않을 수 있어 자동으로 옮기지 않습니다.",
        "원래 위치에 두기",
        "이번에는 격리하지 않습니다. 안전하다는 뜻은 아닙니다. 출처가 확실하지 않다면 열지 말고 보낸 사람이나 IT 담당자에게 확인하세요.",
        "위험을 설명할 정보가 부족합니다. 여기서는 조치할 수 없습니다.",
    ),
    "de": (
        "Was ist das Risiko?",
        "Die Datei hat beim Scan eine Warnung ausgelöst. Sie könnte schädlich sein. Die Warnung beweist weder, dass es Schadsoftware ist, noch dass sie ausgeführt wurde. Der genaue Auslöser fehlt im Antrag. Ist sie schädlich, könnte das Öffnen oder Ausführen Ihre Daten gefährden.",
        "Warum entscheiden Sie?",
        "In Quarantäne verschieben",
        "Die Datei lässt sich am bisherigen Ort nicht mehr öffnen. Programme, die sie brauchen, funktionieren dann eventuell nicht. Deshalb wird sie nicht automatisch verschoben.",
        "Datei behalten",
        "Die Datei bleibt an ihrem Ort. Das bedeutet nicht, dass sie sicher ist. Bei unklarer Herkunft nicht öffnen, sondern beim Absender oder der IT nachfragen.",
        "Für eine Einschätzung fehlen Informationen. Hier ist keine Aktion möglich.",
    ),
    "fr": (
        "Quel est le risque ?",
        "Ce fichier a déclenché une alerte pendant l’analyse. Il peut être dangereux, mais rien ne prouve ici qu’il est malveillant ou qu’il a été exécuté. La demande ne précise pas la cause de l’alerte. Si le fichier est malveillant, l’ouvrir ou l’exécuter pourrait mettre vos données en danger.",
        "Pourquoi vous demander de décider ?",
        "Mettre en quarantaine",
        "Le fichier ne pourra plus être ouvert à son emplacement actuel. Les applications qui en dépendent risquent de ne plus fonctionner. Le déplacement n’est donc pas automatique.",
        "Conserver le fichier",
        "Le fichier reste en place. Cela ne garantit pas qu’il est sûr. En cas de doute sur son origine, ne l’ouvrez pas et consultez l’expéditeur ou le service informatique.",
        "Les informations sont insuffisantes pour expliquer le risque. Aucune action n’est disponible ici.",
    ),
    "es": (
        "¿Qué riesgo hay?",
        "Este archivo generó una alerta durante el análisis. Puede ser dañino, pero la alerta no demuestra que sea malicioso ni que se haya ejecutado. La solicitud no indica la causa exacta. Si fuera dañino, abrirlo o ejecutarlo podría poner tus datos en riesgo.",
        "¿Por qué debes decidir?",
        "Poner en cuarentena",
        "El archivo ya no se podrá abrir desde su ubicación original. Las aplicaciones que lo necesitan podrían dejar de funcionar. Por eso no se mueve automáticamente.",
        "Conservar el archivo",
        "El archivo seguirá en su sitio. Eso no significa que sea seguro. Si no conoces su origen, no lo abras todavía; consulta con quien lo envió o con soporte técnico.",
        "Falta información para explicar el riesgo. No puedes realizar ninguna acción aquí.",
    ),
    "it": (
        "Qual è il rischio?",
        "Durante la scansione questo file ha generato un avviso. Potrebbe essere dannoso, ma non è una prova che sia un malware o che sia stato eseguito. La richiesta non indica la causa precisa. Se fosse dannoso, aprirlo o eseguirlo potrebbe mettere a rischio i tuoi dati.",
        "Perché devi decidere tu?",
        "Metti in quarantena",
        "Il file non si potrà più aprire dalla posizione originale. Le app che lo usano potrebbero non funzionare, perciò non viene spostato automaticamente.",
        "Mantieni il file",
        "Il file rimane al suo posto. Non significa che sia sicuro. Se non ne conosci la provenienza, non aprirlo e chiedi al mittente o al personale IT.",
        "Mancano le informazioni per spiegare il rischio. Qui non è possibile intervenire.",
    ),
    "pt-BR": (
        "Qual é o risco?",
        "Este arquivo gerou um alerta durante a verificação. Ele pode ser perigoso, mas o alerta não prova que seja malicioso nem que tenha sido executado. A solicitação não informa a causa exata. Se for malicioso, abrir ou executar o arquivo pode colocar seus dados em risco.",
        "Por que você precisa decidir?",
        "Colocar em quarentena",
        "O arquivo não poderá mais ser aberto no local original. Aplicativos que dependem dele podem parar de funcionar, por isso ele não é movido automaticamente.",
        "Manter o arquivo",
        "O arquivo permanece no local. Isso não significa que seja seguro. Se não souber a origem, não o abra antes de consultar quem o enviou ou a equipe de TI.",
        "Faltam informações para explicar o risco. Nenhuma ação está disponível aqui.",
    ),
    "nl": (
        "Wat is het risico?",
        "Dit bestand gaf tijdens de scan een waarschuwing. Het kan schadelijk zijn, maar dat bewijst niet dat het malware is of dat het is uitgevoerd. Het verzoek noemt de precieze aanleiding niet. Als het schadelijk is, kan openen of uitvoeren uw gegevens in gevaar brengen.",
        "Waarom beslist u?",
        "In quarantaine plaatsen",
        "Het bestand kan niet meer vanaf de oorspronkelijke locatie worden geopend. Apps die het nodig hebben werken dan mogelijk niet meer. Daarom wordt het niet automatisch verplaatst.",
        "Bestand behouden",
        "Het bestand blijft staan. Dat betekent niet dat het veilig is. Is de herkomst onduidelijk? Open het nog niet en vraag het na bij de afzender of de IT-afdeling.",
        "Er is te weinig informatie om het risico toe te lichten. Hier is geen actie mogelijk.",
    ),
    "pl": (
        "Jakie jest ryzyko?",
        "Podczas skanowania ten plik wywołał alert. Może być szkodliwy, ale alert nie dowodzi, że jest złośliwy ani że został uruchomiony. Wniosek nie podaje dokładnej przyczyny. Jeśli plik jest szkodliwy, otwarcie go lub uruchomienie może zagrozić Twoim danym.",
        "Dlaczego to Ty decydujesz?",
        "Przenieś do kwarantanny",
        "Pliku nie będzie można otworzyć z pierwotnej lokalizacji. Programy, które go potrzebują, mogą przestać działać, dlatego nie jest przenoszony automatycznie.",
        "Zachowaj plik",
        "Plik pozostanie na miejscu. Nie oznacza to, że jest bezpieczny. Jeśli nie znasz źródła, nie otwieraj go i zapytaj nadawcę lub dział IT.",
        "Brak danych do wyjaśnienia ryzyka. Nie można tu podjąć działania.",
    ),
    "sv": (
        "Vad är risken?",
        "Filen gav en varning vid genomsökningen. Den kan vara skadlig, men varningen bevisar inte att den är skadlig kod eller att den har körts. Förslaget anger inte den exakta orsaken. Om filen är skadlig kan dina uppgifter äventyras om du öppnar eller kör den.",
        "Varför behöver du bestämma?",
        "Flytta till karantän",
        "Filen kan inte längre öppnas från sin gamla plats. Appar som behöver den kan sluta fungera. Därför flyttas den inte automatiskt.",
        "Behåll filen",
        "Filen ligger kvar. Det betyder inte att den är säker. Om du är osäker på ursprunget, öppna den inte utan fråga avsändaren eller IT.",
        "Det saknas uppgifter för att förklara risken. Ingen åtgärd är tillgänglig här.",
    ),
    "tr": (
        "Risk nedir?",
        "Bu dosya tarama sırasında güvenlik uyarısı verdi. Zararlı olabilir, ancak bu uyarı zararlı yazılım olduğunu veya çalıştırıldığını kanıtlamaz. Öneride uyarının kesin nedeni belirtilmiyor. Dosya zararlıysa açılması veya çalıştırılması verilerinizi riske atabilir.",
        "Kararı neden siz veriyorsunuz?",
        "Karantinaya taşı",
        "Dosya artık eski konumundan açılamaz. Ona ihtiyaç duyan uygulamalar çalışmayabilir. Bu yüzden dosya otomatik olarak taşınmaz.",
        "Dosyayı yerinde bırak",
        "Dosya yerinde kalır. Bu, güvenli olduğu anlamına gelmez. Kaynağından emin değilseniz açmadan önce gönderene veya BT ekibine danışın.",
        "Riski açıklamak için yeterli bilgi yok. Burada işlem yapılamaz.",
    ),
    "uk": (
        "У чому ризик?",
        "Під час перевірки цей файл викликав попередження. Він може бути небезпечним, але це не доводить, що він шкідливий або що його запускали. Точної причини в запиті не вказано. Якщо файл шкідливий, його відкриття чи запуск може поставити під загрозу ваші дані.",
        "Чому рішення за вами?",
        "Перемістити до карантину",
        "Файл більше не можна буде відкрити з початкового місця. Програми, яким він потрібен, можуть перестати працювати, тому переміщення не автоматичне.",
        "Залишити файл",
        "Файл залишиться на місці. Це не означає, що він безпечний. Якщо джерело невідоме, не відкривайте його й зверніться до відправника або ІТ-фахівця.",
        "Недостатньо даних, щоб пояснити ризик. Дію тут виконати неможливо.",
    ),
    "id": (
        "Apa risikonya?",
        "Berkas ini memicu peringatan saat dipindai. Berkas mungkin berbahaya, tetapi peringatan ini tidak membuktikan bahwa berkas itu berbahaya atau sudah dijalankan. Permintaan tidak menyebutkan penyebab pastinya. Jika berkas memang berbahaya, membuka atau menjalankannya dapat membahayakan data Anda.",
        "Mengapa Anda perlu memutuskan?",
        "Pindahkan ke karantina",
        "Berkas tidak lagi bisa dibuka dari lokasi asal. Aplikasi yang membutuhkannya mungkin berhenti berfungsi, jadi berkas tidak dipindahkan secara otomatis.",
        "Biarkan berkas",
        "Berkas tetap di tempatnya. Ini tidak berarti berkas aman. Jika asalnya tidak jelas, jangan dibuka dulu; tanyakan kepada pengirim atau tim TI.",
        "Informasi tidak cukup untuk menjelaskan risikonya. Tidak ada tindakan yang tersedia di sini.",
    ),
}
if set(REVIEW) != set(DATA):
    raise ValueError("Missing review language")
for lang, messages in REVIEW.items():
    CAT[lang].update(zip(RISK_KEYS, messages, strict=True))
KEYS += RISK_KEYS
SERVICE_KEYS = ('action_failed', 'internal_error', 'invalid_params', 'network_busy')
SERVICE_ERRORS = {
    'en': ('The requested action failed.', 'The service could not complete the operation.', 'Invalid request parameters or missing target.', 'Another network change is in progress.'),
    'zh-Hant': ('要求的操作執行失敗。', '服務無法完成這項操作。', '要求的參數無效，或找不到指定的目標。', '另一項網路變更正在進行中。'),
    'zh-Hans': ('请求的操作执行失败。', '服务无法完成此操作。', '请求参数无效，或找不到指定的目标。', '另一项网络更改正在进行中。'),
    'ja': ('要求された操作に失敗しました。', 'サービスが操作を完了できませんでした。', 'パラメーターが無効か、対象が見つかりません。', '別のネットワーク変更が進行中です。'),
    'ko': ('요청한 작업이 실패했습니다.', '서비스가 작업을 완료하지 못했습니다.', '매개변수가 잘못되었거나 대상을 찾을 수 없습니다.', '다른 네트워크 변경이 진행 중입니다.'),
    'de': ('Die angeforderte Aktion ist fehlgeschlagen.', 'Der Dienst konnte den Vorgang nicht abschließen.', 'Ungültige Parameter oder Ziel nicht gefunden.', 'Eine andere Netzwerkänderung läuft.'),
    'fr': ('L’action demandée a échoué.', 'Le service n’a pas pu terminer l’opération.', 'Paramètres invalides ou cible introuvable.', 'Une autre modification du réseau est en cours.'),
    'es': ('La acción solicitada falló.', 'El servicio no pudo completar la operación.', 'Parámetros no válidos o destino no encontrado.', 'Hay otro cambio de red en curso.'),
    'it': ('L’azione richiesta non è riuscita.', 'Il servizio non ha completato l’operazione.', 'Parametri non validi o destinazione non trovata.', 'È in corso un’altra modifica di rete.'),
    'pt-BR': ('A ação solicitada falhou.', 'O serviço não conseguiu concluir a operação.', 'Parâmetros inválidos ou destino não encontrado.', 'Outra alteração de rede está em andamento.'),
    'nl': ('De gevraagde actie is mislukt.', 'De dienst kon de bewerking niet voltooien.', 'Ongeldige parameters of doel niet gevonden.', 'Er wordt al een netwerkwijziging uitgevoerd.'),
    'pl': ('Żądana akcja nie powiodła się.', 'Usługa nie mogła ukończyć operacji.', 'Nieprawidłowe parametry lub brak celu.', 'Trwa już inna zmiana ustawień sieci.'),
    'sv': ('Den begärda åtgärden misslyckades.', 'Tjänsten kunde inte slutföra åtgärden.', 'Ogiltiga parametrar eller så saknas målet.', 'En annan nätverksändring pågår.'),
    'tr': ('İstenen işlem başarısız oldu.', 'Hizmet işlemi tamamlayamadı.', 'Parametreler geçersiz veya hedef bulunamadı.', 'Başka bir ağ değişikliği sürüyor.'),
    'uk': ('Не вдалося виконати запитану дію.', 'Служба не змогла завершити операцію.', 'Некоректні параметри або ціль не знайдено.', 'Уже триває інша зміна налаштувань мережі.'),
    'id': ('Tindakan yang diminta gagal.', 'Layanan tidak dapat menyelesaikan operasi.', 'Parameter tidak valid atau target tidak ditemukan.', 'Perubahan jaringan lain sedang berlangsung.'),
}
for lang, catalog in CAT.items():
    catalog.update(zip(SERVICE_KEYS, SERVICE_ERRORS[lang], strict=True))
KEYS += list(SERVICE_KEYS)
MARK_FP = {
    "en": "Also mark as false positive (records feedback; never modifies rules automatically)",
    "zh-Hant": "同時標記為誤報（記錄回饋，不會自動修改偵測規則）",
    "zh-Hans": "同时标记为误报（记录反馈，不会自动修改检测规则）",
    "ja": "誤検知として記録する（フィードバックのみ記録し、ルールは自動変更しません）",
    "ko": "오탐으로 함께 표시(피드백만 기록하며 규칙을 자동 변경하지 않음)",
    "de": "Zusätzlich als Fehlalarm markieren (nur Feedback, keine Regeländerung)",
    "fr": "Marquer aussi comme faux positif (journalise l’avis sans modifier les règles)",
    "es": "Marcar también como falso positivo (registra el aviso sin cambiar reglas)",
    "it": "Segna anche come falso positivo (registra il feedback senza cambiare regole)",
    "pt-BR": "Marcar também como falso positivo (registra retorno sem alterar regras)",
    "nl": "Ook markeren als vals-positief (slaat feedback op zonder regels te wijzigen)",
    "pl": "Oznacz też jako fałszywy alarm (zapisuje opinię bez zmiany reguł)",
    "sv": "Markera även som falsklarm (sparar återkoppling utan att ändra regler)",
    "tr": "Yanlış pozitif olarak da işaretle (yalnızca geri bildirim kaydeder)",
    "uk": "Також позначити як хибне спрацювання (лише відгук, без зміни правил)",
    "id": "Tandai juga sebagai positif palsu (hanya mencatat umpan balik)",
}
for lang, catalog in CAT.items():
    catalog["mark_fp"] = MARK_FP[lang]
KEYS.append("mark_fp")
ERROR = {
    "EXECUTION_FAILED": "action_failed", "INTERNAL_ERROR": "internal_error",
    "IPC_INVALID_PARAMS": "invalid_params", "NETWORK_BUSY": "network_busy",
    "IPC_UNAVAILABLE": "offline", "CONSOLE_AGENT_UNAVAILABLE": "offline",
    "IPC_UNAUTHORIZED": "denied", "IPC_UNSAFE_ENDPOINT": "denied",
    "PROPOSAL_EXPIRED": "expired", "TARGET_DRIFT": "stale",
    "INVALID_PROPOSAL_STATE": "stale", "PROPOSAL_NOT_FOUND": "stale",
}


def choose(tag):
    tag = (tag or "").replace("_", "-").lower().split(".")[0]
    # A written script is more specific than a region (e.g. zh-Hans-HK).
    parts = tag.split("-")
    if parts[0] == "zh":
        if "hans" in parts or "chs" in parts:
            return "zh-Hans"
        if "hant" in parts or "cht" in parts:
            return "zh-Hant"
        return "zh-Hant" if any(x in parts for x in ("tw", "mo", "hk")) else "zh-Hans"
    if tag.startswith("chinese (traditional)") or tag.startswith("chinese-taiwan"):
        return "zh-Hant"
    if tag.startswith("chinese (simplified)") or tag.startswith("chinese-china"):
        return "zh-Hans"
    return next((k for k in CAT if k.lower().split("-")[0] == tag.split("-")[0]), "en")
