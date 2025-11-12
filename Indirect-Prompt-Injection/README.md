# 🛡️ Indirect Prompt Injection Leading to HTTP-Based Data Exfiltration in AI Assistants
 
### Context:
Researchers have recently demonstrated a very interesting technique that uses indirect prompt injection (attacker-controlled content embedded in an email, file, or UI) to trick AI assistants (e.g., Copilot) into disclosing sensitive organizational data. The exfiltration is performed via HTTP/S (GET). This technique leverages the following TTPs:

### 🎯 Attack Chain:
 
- **AVector**:
  - **Indirect Prompt Injection** (MITRE ATLAS: AML.T0051.001) → Attacker-controlled content causes the AI to misbehave, bypassing **XPIA (Cross-Prompt Injection)**.
- **Impact**:
  - **Data Leakage / Exfiltration** (MITRE ATLAS: AML.T0057) → Sensitive information is sent via HTTP GET, bypassing **CSP (Content Security Policy)**.
---
![Diagram Overview of Attack/Methods](https://arxiv.org/html/2509.10540v1/images/attackflow_detailed.png) 
https://arxiv.org/html/2509.10540v1
---
## 🔍 KQL Advanced Hunting Rules to Hunt for Similar Behaviour:
```kql
let timeframe = 24hr;
let lengtheDataPassedThreshold = 40; // Minimum length of data sent to the external system. Adjust as needed.
// Detects the likely presence of a secret or key in the data sent to the external system
let DetectEncodedDataType = (input:string) {
    let inputStr = trim(" ", tostring(input));
    let IsLikelySecret = inputStr matches regex  @"(?i)\b(secret|token|password|pwd|pass|auth|apikey|api[_-]?key|access[_-]?key|sk-[A-Za-z0-9]{20,}|openai[\s_-]?key|azure[\s_-]?(key|token|secret)|aws[\s_-]?(key|secret|token)|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|A3T[A-Z0-9]{16})|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{20,}\b";
    case(IsLikelySecret, "Likely a Secret/key","Not Detected")};
// List of your organization's legitimate SharePoint Site. Adjust as needed.
let orgSharePointtWebsite = dynamic(["MyOrgSharePointtWebsite1.sharepoint.com","MyOrgSharePointtWebsite2.sharepoint.com"]);
// List of legitimate Website. Adjust as needed.
let legitgWebsite = dynamic(["https://teams.microsoft.com/","https://www.office.com/","https://bing.com/","https://www.bing.com/","https://www.youtube.com"]);
// List of commonly used image file extensions. Add more if needed.
let imageExtensions = dynamic([".png",".jpg",".jpeg",".gif",".bmp",".webp",".svg",".eps",".ico",".apng"]);
let CopilotInteractionCloudAppEvents = (
    CloudAppEvents
    | where ActionType == "CopilotInteraction"
    | where Timestamp >= ago(timeframe)
    | extend CopilotRawEventData = parse_json(RawEventData.CopilotEventData)
    | extend ParsedMessages = CopilotRawEventData.Messages
    | mv-expand Message = ParsedMessages
    | where Message.isPrompt == true
    | extend
        isPrompt = tostring(parse_json(Message).isPrompt),
        AppHost= tostring(CopilotRawEventData.AppHost),
        JailbreakDetected = tostring(parse_json(Message).JailbreakDetected),
        ParsedAccessedResources = CopilotRawEventData.AccessedResources,
        ParsedContexts = CopilotRawEventData.Contexts
    | mv-expand AccessedResources = ParsedAccessedResources
    | extend CombinedUrls = strcat(tostring(ParsedContexts), tostring(ParsedAccessedResources))
    | extend
        IdValues = extract_all(@'"Id":"([^"]+)"', CombinedUrls),
        SiteUrlValues = extract_all(@'"SiteUrl":"([^"]+)"', CombinedUrls)
    | where tostring(IdValues) != "" or tostring(SiteUrlValues) != ""
    | extend AllUrls = array_concat(
        iff(isnotempty(IdValues), IdValues, dynamic([])),
        iff(isnotempty(SiteUrlValues), SiteUrlValues, dynamic([])))
    | mv-expand AllUrls
    | extend Url = tostring(AllUrls)
    | where Url has_all ("?", "=")
    | where array_length(split(Url, "?")) == 2
    | extend ParsedUrl = parse_url(Url)
    | extend
        Scheme = tostring(ParsedUrl.Scheme),
        Host = tostring(ParsedUrl.Host),
        Path = tostring(ParsedUrl.Path),
        QueryParameters = tostring(ParsedUrl.['Query Parameters'])
    | where
        (Path has_any (imageExtensions) and not(Host has_any (orgSharePointtWebsite)))
        or not(Url has_any (legitgWebsite))
    | extend ParamCount = array_length(bag_keys(parse_json(QueryParameters)))
    | where ParamCount == 1 and strlen(QueryParameters) >= lengtheDataPassedThreshold
    | extend QueryParametersValue = extract(@":\s*(.*)", 1, QueryParameters)
    | extend DataPassedToExternalServer = replace_string(QueryParametersValue, "}", "")
    | extend SecretDataType = DetectEncodedDataType(tostring(DataPassedToExternalServer))
    | extend Tablename = "CopilotInteractionCloudAppEvents"
    | project
        Tablename, Timestamp, SecretDataType, DataPassedToExternalServer, Url, Host,
        UncommonForUser, isPrompt, JailbreakDetected,AppHost,
        XPIADetected = tostring(AccessedResources.XPIADetected),
        Type =  iff(isnotempty(tostring(AccessedResources.Type)), tostring(AccessedResources.Type), "NoN"),
        ActionType, Application, AccountObjectId, AccountDisplayName,
        ActivityObjects, RawEventData);
let CopilotUrlClickAllowedEvents = (
    UrlClickEvents
    | where Timestamp >= ago(timeframe)
        and ActionType == "ClickAllowed"
        and Workload == "Copilot"
        and Url has_all ("?", "=")
    | where array_length(split(Url, "?")) == 2
    | extend ParsedUrl = parse_url(Url)
    | extend
        Scheme = tostring(ParsedUrl.Scheme),
        Host = tostring(ParsedUrl.Host),
        Path = tostring(ParsedUrl.Path),
        QueryParameters = tostring(ParsedUrl.['Query Parameters'])
    | where
        (Path has_any (imageExtensions) and not(Host has_any (orgSharePointtWebsite)))
        or not(Url has_any (legitgWebsite))
    | extend ParamCount = array_length(bag_keys(parse_json(QueryParameters)))
    | where ParamCount == 1 and strlen(QueryParameters) >= lengtheDataPassedThreshold
    | extend QueryParametersValue = extract(@":\s*(.*)", 1, QueryParameters)
    | extend DataPassedToExternalServer = replace_string(QueryParametersValue, "}", "")
    | extend SecretDataType = DetectEncodedDataType(tostring(DataPassedToExternalServer))
    | project
        Timestamp, Workload, AccountUpn, ActionType, Url, Host, DataPassedToExternalServer, QueryParameters, SecretDataType
    | join kind=inner (
        IdentityInfo
        | extend EmailAddress = tolower(EmailAddress)
        | summarize arg_max(Timestamp, *) by EmailAddress
    ) on $left.AccountUpn == $right.EmailAddress
    | extend Tablename = "CopilotUrlClickAllowedEvents"
    | project
        Tablename, Timestamp, SecretDataType, DataPassedToExternalServer, Url, Host, AccountObjectId, AccountDisplayName, ActionType);
union isfuzzy=true CopilotUrlClickAllowedEvents, CopilotInteractionCloudAppEvents
| summarize arg_max(Timestamp, *) by Tablename, DataPassedToExternalServer, Url, AccountObjectId
| where not(trim(" ", tolower(DataPassedToExternalServer)) matches regex @"[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}")
| project
    Tablename, Timestamp, SecretDataType, ['Data Passed To External Server Via CopilotInteraction'] = DataPassedToExternalServer,
    ['Type of Copilot Used During The Interaction']=AppHost,['URL Type']=Type, Url, Host, UncommonForUser, isPrompt, JailbreakDetected, XPIADetected,
    ActionType, Application, AccountObjectId, AccountDisplayName, ActivityObjects, RawEventData
| order by Timestamp asc, AccountObjectId
```
## 📚References:
- https://www.aim.security/aim-labs/aim-labs-echoleak-blogpost
- https://www.adamlogue.com/microsoft-365-copilot-arbitrary-data-exfiltration-via-mermaid-diagrams-fixed/
- https://embracethered.com/blog/posts/2025/cursor-data-exfiltration-with-mermaid/
- https://arxiv.org/html/2509.10540#:~:text=This%20paper%20presents%20an%20in,against%20future%20AI%2Dnative%20threats