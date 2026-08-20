import requests
import logging
import json
import time
import datetime
try:
    # Optional vendor helper used only by getHostIdsByPDQL() (asset-removal
    # tooling, not part of the Vulnaware export path). Not vendored here —
    # fall back to a no-op shim so the SDK stays importable without it.
    import log_file
except ImportError:
    class _NoOpLogFile:
        @staticmethod
        def write(text=""):
            logging.getLogger("PTVM.log_file").debug(text)
    log_file = _NoOpLogFile()

"""
Неофициальный SDK для работы с PT VM через API
https://addons.ptsecurity.com/ptvm-sdk
https://gitlab.com/bsploit/ptvm_sdk/
"""

class PTVM(object):
    login = ""
    password = ""
    ptvm_host = ""
    ptvm_api_port = 3334
    ptvm_front_port = 443
    client_secret = ""
    access_token = ""
    sleepBetweenQueryPDQLAndGettingDATA = 10  # sleep between 2 requests: search and get data by pdqlToken

    # -- Vulnaware hardening ------------------------------------------------ #
    # Set by MaxPatrolApiExporter from scanner.maxpatrol.api.*.  Defaults keep
    # the SDK's original behaviour for any caller that does not set them.
    #
    # verify: passed straight to requests — False (no verification), True
    #   (system trust store), or a path to a CA bundle for an internal CA.
    # request_timeout: seconds, per request.  requests has NO default timeout,
    #   so without this a black-holed appliance blocks the caller forever; the
    #   scanner-import job runs with max_instances=1 behind an advisory lock,
    #   so "forever" means ingestion stops until the worker is restarted.
    # export_timeout_seconds: wall-clock budget for the whole export, retries
    #   included.  See exportByPDQLByGroup.
    verify = False
    request_timeout = 60
    export_timeout_seconds = 900

    # Hard ceiling on export retries, independent of the wall-clock budget.
    # See exportByPDQLByGroup for why a deadline alone is not a bound.
    MAX_EXPORT_ATTEMPTS = 20

    def __init__(self, host, client_secret, login, password):
        # The original disabled urllib3's InsecureRequestWarning here, process
        # wide and unconditionally — for every library in the process, whether
        # or not this client ever ran unverified.  It is left in place: with a
        # single request helper below, Python's default "once per location"
        # warning filter surfaces it exactly once per process, which is the
        # right amount.  connect() also states it in the structured log.
        self.logger = logging.getLogger('PTVM.' + __name__)
        self.ptvm_host = host
        self.login = login
        self.client_secret = client_secret
        self.password = password

    def _request(self, method, url, **kwargs):
        """Every request on Vulnaware's export path goes through here.

        Applying the timeout and the verify setting in one place is the point:
        26 call sites each passing ``verify=False`` and no timeout is how both
        defects got in, and a helper makes the next added call inherit the
        right behaviour instead of copying the wrong one.
        """
        kwargs.setdefault("timeout", self.request_timeout)
        kwargs.setdefault("verify", self.verify)
        # requests.get/.post rather than requests.request(method, ...): the
        # rest of this SDK calls the verb functions, so keeping to them means
        # one way to stub `requests` rather than two.
        return getattr(requests, method.lower())(url, **kwargs)

    def connect(self):
        """ установка соединения, получение access токена"""
        if not self.verify:
            # Said once, at the point credentials first leave the process.
            # This traffic carries MP_LOGIN / MP_PWD / MP_CLIENT_SECRET and the
            # bearer token they mint, so an operator should be able to find out
            # from the log that nobody checked who is on the other end.
            self.logger.warning(
                "MaxPatrol API: TLS certificate verification is OFF for %s — "
                "credentials are exposed to anyone on the path. Set "
                "scanner.maxpatrol.api.verify_tls true, or point "
                "scanner.maxpatrol.api.ca_path at your internal CA.",
                self.ptvm_host,
            )
        try:
            headers = {'Content-Type': 'application/x-www-form-urlencoded'}
            data = {"grant_type": "password", "client_id": "mpx", "client_secret": self.client_secret,
                    "scope": "mpx.api", "response_type": "code id_token token",
                    "username": self.login, "password": self.password}
            #"scope": "authorization offline_access mpx.api ptkb.api"
            url = "https://" + self.ptvm_host + ":" + str(self.ptvm_api_port) + "/connect/token"
            r = self._request("POST", url, data=data, headers=headers)
            self.access_token = r.json()["access_token"]
            self.authHeader = {'Authorization': 'Bearer ' + self.access_token}
            self.logger.debug("Got access token")
        except Exception:
            self.logger.error("unable to get token ", exc_info=True)

    #Получить список групп и их ID - нужно что бы формировать PDQL по конкретной группе активов
    def getGroupsInfo(self):
        """ Получение списка групп активов """
        tasks = {}
        try:
            url = "https://" + self.ptvm_host + ":" + str(
                self.ptvm_front_port) + "/api/assets_temporal_readmodel/v2/groups/hierarchy"
            #r = requests.get(url, headers=self.authHeader, proxies=proxies, verify=False)
            r = requests.get(url, headers=self.authHeader, verify=False)
            assets_groups = r.json()
            #print(assets_groups)

        except:
            self.logger.error("unable to get groups ", exc_info=True)
        return tasks

    def scanTaskStart(self, taskId):
        """ запуск задачи скана по идентификатору задачи"""
        try:
            data = {}
            url = "https://" + self.ptvm_host + ":" + str(
                self.ptvm_front_port) + "/api/scanning/v3/scanner_tasks/" + taskId + "/start"
            r = requests.post(url, headers=self.authHeader, data=data, verify=False)
        except:
            self.logger.error("unable to start task " + taskId, exc_info=True)

    def scanTaskStop(self, taskId):
        """ остановка задачи скана по идентификатору задачи"""
        try:
            data = {}
            url = "https://" + self.ptvm_host + ":" + str(
                self.ptvm_front_port) + "/api/scanning/v3/scanner_tasks/" + taskId + "/stop"
            r = requests.post(url, headers=self.authHeader, data=data, verify=False)
        except:
            self.logger.error("unable to stop task " + taskId, exc_info=True)

    def getScanTasks(self):
        """ Получение списка задач сканирования """
        tasks = {}
        try:
            url = "https://" + self.ptvm_host + ":" + str(self.ptvm_front_port) + "/api/scanning/v3/scanner_tasks"
            r = requests.get(url, headers=self.authHeader, verify=False)
            tasks = r.json()

        except:
            self.logger.error("unable to get scam tasks ", exc_info=True)
        return tasks

    def queryPDQL(self, pdql):
        """ Выполнение PDQL запроса, возвращается токен доступа к результатам
        (сами данные не возвращаются их необходимо запрашивать по токену с помощью getDataByPDQLToken) """
        token = None
        try:
            headers = {'Content-Type': 'application/json', 'Authorization': 'Bearer ' + self.access_token}
            data = {"pdql": pdql, "includeNestedGroups": "true", "utcOffset": "+03:00"}
            url = "https://" + self.ptvm_host + ":" + str(self.ptvm_front_port) + "/api/assets_temporal_readmodel/v1/assets_grid"
            #r = requests.post(url, data=json.dumps(data), headers=headers, proxies=proxies, verify=False)
            r = requests.post(url, data=json.dumps(data), headers=headers, verify=False)
            #print('Debug :', r.json())
            token = r.json()["token"]
        except:
            self.logger.error("unable to query PDQL " + pdql, exc_info=True)
        return token

    #From assets groups - Выполнение PDQL запроса, возвращается токен доступа к результатам
    def queryPDQLbyGroup(self, pdql, groupid):
        """ Выполнение PDQL запроса, возвращается токен доступа к результатам (сами данные не возвращаются их
        необходимо запрашивать по токену с помощью getDataByPDQLToken) """
        token = None
        try:
            headers = {'Content-Type': 'application/json', 'Authorization': 'Bearer ' + self.access_token}
            data = {"pdql": pdql, "selectedGroupIds": groupid, "includeNestedGroups": "true", "utcOffset": "+03:00"}
            url = "https://" + self.ptvm_host + ":" + str(self.ptvm_front_port) + "/api/assets_temporal_readmodel/v1/assets_grid"
            r = self._request("POST", url, data=json.dumps(data), headers=headers)
            token = r.json()["token"]
        except Exception:
            self.logger.error("unable to query PDQL " + pdql, exc_info=True)
        return token

    #это простой запрос который возвращает данные в json
    def getDataByPDQLToken(self, pdqlToken, limit):
        """  Запрос данных по pdqlToken, возвращается limit записей. Перед вызовом лучше вводить таймаутом,
        т.к. иногда возникает ситуация, когда ничего не возвращается."""
        url = "https://" + self.ptvm_host + ":" + str(
            self.ptvm_front_port) + "/api/assets_temporal_readmodel/v1/assets_grid/data?limit=" + str(
            limit) + "&pdqlToken=" + pdqlToken
        #r = requests.get(url, headers=self.authHeader, proxies=proxies, verify=False)
        r = requests.get(url, headers=self.authHeader, verify=False)
        #print('Debug :', r.json())
        response = r.json()
        records = response["records"]
        return records

    def getHostIdByIP(self, ip):
        """ Поиска идентификатора ассета по IP адресу """
        id = None
        pdql = "filter(Host.IpAddress = " + ip + ")| select(@Host, Host.OsName, Host.@UpdateTime, Host.IpAddress)"
        token = self.queryPDQL(pdql)
        time.sleep(self.sleepBetweenQueryPDQLAndGettingDATA)
        if token != None:
            records = self.getDataByPDQLToken(token, 10)
            if len(records) == 1:
                id = records[0]["@Host"]["id"]
            else:
                self.logger.warning("More than one record found for " + ip)
        return id

    def getHostIdsByPDQL(self, pdql, limit=10000):
        """ Поиска идентификатора ассета по PDQL запросу """
        ids = []
        token = self.queryPDQL(pdql)
        time.sleep(self.sleepBetweenQueryPDQLAndGettingDATA)
        if token != None:
            records = self.getDataByPDQLToken(token, limit)
            #print(records)
            for rec in records:
                ids.append(rec["@Host"]["id"])
                print(f"[INFO] Найден хост на удаление {rec['@Host']['name']}, {rec['@Host']['id']}")
                log_file.write(text=f"[INFO] Найден хост на удаление {rec['@Host']['name']}, {rec['@Host']['id']}")

        return ids

    def exportByPDQL(self, pdql, fileName):
        """ Экспорт данных в CSV файл на базе PDQL запроса """
        try:
            token = self.queryPDQL(pdql)
            time.sleep(self.sleepBetweenQueryPDQLAndGettingDATA)
            url = "https://" + self.ptvm_host + ":" + str(self.ptvm_front_port) + "/api/assets_temporal_readmodel/v1/assets_grid/export?pdqlToken=" + token
            r = requests.get(url, headers=self.authHeader, verify=False)
            open(fileName, 'wb').write(r.content)
        except:
            self.logger.error("unable exportByPDQL ", exc_info=True)

    def _sleep_capped(self, seconds, deadline):
        """Sleep *seconds*, but never past *deadline*.  Returns what it slept.

        Clamping matters as much as the deadline itself: the backoff below
        grows by two minutes a round, so one un-clamped late step overshoots
        the budget it exists to enforce.
        """
        remaining = deadline - time.monotonic()
        naptime = min(max(seconds, 0), max(remaining, 0))
        if naptime > 0:
            time.sleep(naptime)
        return naptime

    #Export with group ID - Выгрузка в CSV файл
    def exportByPDQLByGroup(self, pdql, fileName, sleep_time, gr):
        """Export the PDQL result to a CSV file, retrying while it is not ready.

        The export is generated asynchronously server-side, so a 404 means
        "not ready yet" rather than an error, and the wait grows by two minutes
        each round.

        **Bounded by wall clock, not attempt count.**  The original stopped
        after 11 attempts, which with the growing backoff came to 6710 seconds
        — 112 minutes.  ``scheduling.scanner_import_interval_minutes`` is 3,
        and the job runs with ``max_instances=1`` behind the
        ``job:import_scanner`` advisory lock, so a persistently-unready export
        stopped scanner ingestion for nearly two hours.  Nothing reported it
        either: the health alert only fires once the job returns.  A budget in
        seconds is the number an operator can reason about against their tick
        interval; an attempt count is not.

        At least one fetch is always attempted, however small the budget — a
        run that gave up without asking would report "not ready" having never
        looked.

        Bounded by an attempt cap *as well*, and that is not belt-and-braces
        paranoia: a deadline only terminates if the clock advances, so a caller
        whose sleep does nothing — a test stub, a suspended container resuming
        with a frozen monotonic source — would spin the loop hot forever.
        Whichever limit is reached first ends the run.
        """
        budget = max(1, int(self.export_timeout_seconds or 0) or 900)
        deadline = time.monotonic() + budget
        attempt = 0
        wait = sleep_time

        while attempt < self.MAX_EXPORT_ATTEMPTS:
            attempt += 1
            token = self.queryPDQLbyGroup(pdql, gr)
            if token is None:
                # No token: nothing to fetch, so fall through to the retry
                # decision rather than building a "...pdqlToken=None" URL.
                self.logger.error(
                    "exportByPDQL: no PDQL token (attempt %s)", attempt,
                )
            else:
                url = ("https://" + self.ptvm_host + ":" + str(self.ptvm_front_port)
                       + "/api/assets_temporal_readmodel/v1/assets_grid/export?pdqlToken="
                       + token)
                # The server needs a moment to build the export; on later
                # rounds this is the backoff.  Capped so it cannot outlive the
                # budget.
                self._sleep_capped(wait, deadline)
                try:
                    r = self._request("GET", url, headers=self.authHeader)
                except Exception:
                    self.logger.error("exportByPDQL: request failed (attempt %s)",
                                      attempt, exc_info=True)
                else:
                    if r.status_code == 200:
                        with open(fileName, 'wb') as fh:
                            fh.write(r.content)
                        self.logger.info(
                            "exportByPDQL: exported %d bytes after %s attempt(s)",
                            len(r.content), attempt,
                        )
                        return
                    if r.status_code == 404:
                        wait += 120
                        self.logger.info(
                            "exportByPDQL: export not ready yet (404, attempt %s) "
                            "— next wait %ss",
                            attempt, wait,
                        )
                    else:
                        # 401 expired token, 500, … — writing the body would
                        # put a JSON error page where the importer expects CSV.
                        self.logger.error(
                            "exportByPDQL: HTTP %s (attempt %s): %r",
                            r.status_code, attempt, r.content[:200],
                        )

            if deadline - time.monotonic() <= 0:
                break
            if token is None:
                # Nothing was fetched this round, so nothing has slept yet.
                self._sleep_capped(wait, deadline)
                wait += 120

        self.logger.error(
            "exportByPDQL: giving up after %s attempt(s) (budget %ss, cap %s "
            "attempts — scanner.maxpatrol.api.export_timeout_seconds); the "
            "import job is free to run again on its next tick",
            attempt, budget, self.MAX_EXPORT_ATTEMPTS,
        )

    #Замер времени между запросами
    def exportByPDQLByGroupWtime(self, pdql, fileName, gr):
        """ Экспорт данных в CSV файл на базе PDQL запроса """
        token = self.queryPDQLbyGroup(pdql, gr)
        # Abort if no token was returned instead of concatenating None into the URL.
        if token is None:
            self.logger.error("unable exportByPDQLByGroupWtime - no PDQL token")
            return
        url = "https://" + self.ptvm_host + ":" + str(self.ptvm_front_port) + "/api/assets_temporal_readmodel/v1/assets_grid/export?pdqlToken=" + token
        #print('Using token: ', token)
        limit = True
        count = 0
        print('Start :', datetime.datetime.now())
        # Bound the polling loop to 60 attempts (~1 hour at 60s) so a permanently
        # failing export does not loop forever.
        while limit and count < 60:
            count += 1
            try:
                #r = requests.get(url, headers=self.authHeader, proxies=proxies, verify=False)
                r = requests.get(url, headers=self.authHeader, verify=False)
                print(r.status_code)
            except:
                print('Waiting :', datetime.datetime.now())
                time.sleep(60)  # sleep 1 minute
            else:
                if r.status_code == 404:
                    print('Waiting :', datetime.datetime.now())
                    time.sleep(60)  # sleep 1 minute
                else:
                    limit = False
                    open(fileName, 'wb').write(r.content)
                    print('[INFO] Готово! :', datetime.datetime.now())

    def removeAssets(self, ids):
        """ удаление ассетов по массиву ID"""
        headers = {'Content-Type': 'application/json', 'Authorization': 'Bearer ' + self.access_token}
        url = "https://" + self.ptvm_host + ":" + str(
            self.ptvm_front_port) + "/api/assets_processing/v1/asset_operations/removeAssets"
        data = {"assetsIds": ids}
        r = requests.post(url, data=json.dumps(data), headers=headers, verify=False)
        return r

    def getLastScanJob(self, scanId, limit=1000):
        """ получение последней задачи по идентификатору скана"""
        details = None
        url = "https://" + self.ptvm_host + ":" + str(
            self.ptvm_front_port) + "/api/scanning/v2/scanner_tasks/" + scanId + "/runs?limit=" + str(
            limit) + "&withErrors=false"
        response = requests.get(url, headers=self.authHeader, verify=False)
        response = response.json()
        details = response["items"][0]
        #print(response)
        return details

    def getScanJobs(self, scanId, errorStatus, status, limit=5000):
        """ получение результатов скана """
        url = "https://" + self.ptvm_host + ":" + str(
            self.ptvm_front_port) + "/api/scanning/v2/runs/" + scanId + "/jobs?errorStatus=" + errorStatus + "&limit=" + str(
            limit) + "&orderby=startedAt+desc&status=" + status
        response = requests.get(url, headers=self.authHeader, verify=False)
        response = response.json()
        records = response["items"]
        return records

    def getJobDetails(self, jobId):
        """ Полуение журнала подзадачи"""
        url = "https://" + self.ptvm_host + ":" + str(
            self.ptvm_front_port) + "/api/scanning/v2/jobs/" + jobId + "/job_errors?limit=50&offset=0&orderBy=occurredAt+desc"
        response = requests.get(url, headers=self.authHeader, verify=False)
        response = response.json()
        records = response["items"]
        return records

    def getScanWithFaildAuth(self, taskId):
        """ Полуение хостов, на которых не прошла аутентфикация"""
        result = []
        scanJob = self.getLastScanJob(taskId)
        if scanJob != None:
            scanId = scanJob["id"]
            jobCount = scanJob["jobCount"]
            scanJobs = self.getScanJobs(scanId, "fail", "finished", jobCount + 30)
            for s in scanJobs:
                target = s["targets"][0]
                jobs = self.getJobDetails(s["id"])
                for j in jobs:
                    if j["type"] in ["Transports.SSH.PKIAuthError", "Transports.DisconnectionError",
                                     "Transports.LoginFailedError"]:
                        result.append(target)
                        break

        return result

    def getAssetDetails(self, assetId):
        url = "https://" + self.ptvm_host + ":" + str(
            self.ptvm_front_port) + "/api/assets_processing/v2/assets_input/assets/" + assetId
        response = requests.get(url, headers=self.authHeader, verify=False)
        respData = response.json()
        return respData

    def addAssetTag(self, assetId, tagName, tagValue):
        respData = self.getAssetDetails(assetId)
        reqdata = self._buildUpdateAssetDetails(assetId)

    def updateAssetDetails(self, assetId, dataToUpdate):
        """dataToUpdate - dict - ключ значение"""
        respData = self.getAssetDetails(assetId)
        reqData = {"softs": {"added": [], "changed": [], "removed": []}, "noTtl": "true", "scanningIntervals": {},
                   "key": {"properties": []}, "os": {"properties": {}}}

        props = respData["os"]["properties"]
        newProps = []
        for p in props:
            name = p["name"]
            newP = {}
            newP["name"] = name
            if name == "(Core.Host).UF_Tag":
                oldtags = set()
                newTagsSet = {}
                if p["value"] != None:
                    oldtags = set(p["value"].split(" "))
                if "addtags" in dataToUpdate:
                    newTagsSet = oldtags.union(set(dataToUpdate["addtags"].split(" ")))
                if "removetags" in dataToUpdate:
                    newTagsSet = oldtags - (set(dataToUpdate["removetags"].split(" ")))
                if "tags" in dataToUpdate:
                    newTagsSet = set(dataToUpdate["tags"].split(" "))
                newTags = " ".join(list(newTagsSet))
                newP["value"] = newTags
                print("!!!TAG " + str(list(newTagsSet)))
            elif name in dataToUpdate:
                newP["value"] = dataToUpdate[name]
            else:
                newP["value"] = p["value"]
            newProps.append(newP)

        reqData["os"]["properties"] = newProps
        reqData["os"]["ports"] = respData["os"]["ports"]
        if "id" in respData["os"]:
            reqData["os"]["id"] = respData["os"]["id"]
        key = respData["key"]
        for k in key:
            if k["name"] == "hostname" and len(k["values"]) == 0:
                print("WARNING HOSTNAME IS NULL")
                k["values"] = [respData["os"]["ports"][0]["ip"]]
        reqData["key"]["properties"] = key

        url = "https://" + self.ptvm_host + ":" + str(
            self.ptvm_front_port) + "/api/assets_processing/v2/assets_input/assets/" + assetId
        # print(json.dumps(reqData))
        headers = {'Content-Type': 'application/json', 'Authorization': 'Bearer ' + self.access_token}
        response = requests.put(url, data=json.dumps(reqData), headers=headers, verify=False)

        # print(response.status_code)




