/***********************IMPORTANT NPCAP LICENSE TERMS***********************
 *
 * Npcap (https://npcap.com) is a Windows packet sniffing driver and library and
 * is copyright (c) 2013-2026 by Nmap Software LLC ("The Nmap Project").  All
 * rights reserved.
 *
 * Even though Npcap source code is publicly available for review, it is not
 * open source software and may not be redistributed or used in other software
 * without special permission from the Nmap Project. The standard (free) version
 * is usually limited to installation on five systems. For more details, see the
 * LICENSE file included with Npcap and also available at
 * https://github.com/nmap/npcap/blob/master/LICENSE. This header file
 * summarizes a few important aspects of the Npcap license, but is not a
 * substitute for that full Npcap license agreement.
 *
 * We fund the Npcap project by selling two types of commercial licenses to a
 * special Npcap OEM edition:
 *
 * 1) The Npcap OEM Redistribution License allows companies distribute Npcap OEM
 * within their products. Licensees generally use the Npcap OEM silent
 * installer, ensuring a seamless experience for end users. Licensees may choose
 * between a perpetual unlimited license or a quarterly term license, along with
 * options for commercial support and updates. Prices and details:
 * https://npcap.com/oem/redist.html
 *
 * 2) The Npcap OEM Internal-Use License is for organizations that wish to use
 * Npcap OEM internally, without redistribution outside their organization. This
 * allows them to bypass the 5-system usage cap of the Npcap free edition. It
 * includes commercial support and update options, and provides the extra Npcap
 * OEM features such as the silent installer for automated deployment. Prices
 * and details: https://npcap.com/oem/internal.html
 *
 * Both of these licenses include updates and support as well as a warranty.
 * Npcap OEM also includes a silent installer for unattended installation.
 * Further details about Npcap OEM are available from https://npcap.com/oem/,
 * and you are also welcome to contact us at sales@nmap.com to ask any questions
 * or set up a license for your organization.
 *
 * Free and open source software producers are also welcome to contact us for
 * redistribution requests. However, we normally recommend that such authors
 * instead ask your users to download and install Npcap themselves. It will be
 * free for them if they need 5 or fewer copies.
 *
 * If the Nmap Project (directly or through one of our commercial licensing
 * customers) has granted you additional rights to Npcap or Npcap OEM, those
 * additional rights take precedence where they conflict with the terms of the
 * license agreement.
 *
 * Since the Npcap source code is available for download and review, users
 * sometimes contribute code patches to fix bugs or add new features. By sending
 * these changes to the Nmap Project (including through direct email or our
 * mailing lists or submitting pull requests through our source code
 * repository), it is understood unless you specify otherwise that you are
 * offering the Nmap Project the unlimited, non-exclusive right to reuse,
 * modify, and relicense your code contribution so that we may (but are not
 * obligated to) incorporate it into Npcap. If you wish to specify special
 * license conditions or restrictions on your contributions, just say so when
 * you send them.
 *
 * This software is distributed in the hope that it will be useful, but WITHOUT
 * ANY WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS
 * FOR A PARTICULAR PURPOSE. Warranty rights and commercial support are
 * available for the OEM Edition described above.
 *
 * Other copyright notices and attribution may appear below this license header.
 * We have kept those for attribution purposes, but any license terms granted by
 * those notices apply only to their original work, and not to any changes made
 * by the Nmap Project or to this entire file.
 *
 ***************************************************************************/
/***************************************************************************
 * NpcapHelper.cpp -- A program used to fetch driver handles for packet.dll*
 * , it is started by packet.dll and uses Named Pipe to communicate with   *
 * packet.dll. This is for "Admin-only mode", as packet.dll runs on        *
 * non-Admin level and NpcapHelper.exe runs on Admin level. If user denies *
 * the UAC prompt, NpcapHelper.exe will not start.                         *
 *                                                                         *
 * This program is based on Microsoft example:                             *
 * https://msdn.microsoft.com/en-us/library/windows/desktop/aa365592%28v=vs.85%29.aspx?f=255&MSPPError=-2147217396
 * https://msdn.microsoft.com/en-us/library/windows/desktop/aa365588%28v=vs.85%29.aspx?f=255&MSPPError=-2147217396
 ***************************************************************************/

#include <stdio.h>
#include <tchar.h>
#include <windows.h>
#include <strsafe.h>
#include <process.h>
//#define _DBG
#include "../debug.h"
#include "HelperProtocol.h"
#include "../../../Common/WpcapNames.h"

#define REQUEST_SIZE sizeof(NPCAP_HELPER_REQUEST)
#define RESPONSE_SIZE sizeof(NPCAP_HELPER_RESPONSE)

#pragma comment(linker, "/subsystem:\"windows\" /entry:\"mainCRTStartup\"")

/* Each instance of NpcapHelper.exe is tied to a parent process, identified by
 * PID on the command-line. Any process owned by the same user SID as that
 * process can access the named pipe to request capture handles. */
DWORD g_sourcePID = 0;

unsigned int __stdcall InstanceThread(void *lpvParam);

VOID GetAnswerToRequest(_In_ HANDLE hClientProcess,
	_In_ const NPCAP_HELPER_REQUEST *pRequest,
	_Out_ NPCAP_HELPER_RESPONSE *pReply) noexcept;


LONG g_ThreadCounter = 0;
void terminateSelf() noexcept
{
	/* Once the last concurrent client has disconnected, we terminate. */
	if (InterlockedDecrement(&g_ThreadCounter) <= 0) {
		HANDLE hself = GetCurrentProcess();
		TerminateProcess(hself, 0);
	}
}

// Adjusts one or more privileges on hToken (which must have TOKEN_ADJUST_PRIVILEGES,
// plus TOKEN_QUERY if ppPreviousState is non-NULL).
// If ppPreviousState is non-NULL, the caller must free *ppPreviousState with HeapFree(GetProcessHeap(), 0, ...).
BOOL SetPrivileges(
	_In_ HANDLE hToken,
	_In_reads_(dwPrivilegeCount) const LPCWSTR* lpszPrivileges,
	_In_ DWORD dwPrivilegeCount,
	_In_ BOOL bEnablePrivilege,
	_Out_opt_ PTOKEN_PRIVILEGES* ppPreviousState = NULL) noexcept
{
	if (ppPreviousState != NULL)
	{
		*ppPreviousState = NULL;
	}
	if (hToken == NULL || lpszPrivileges == NULL || dwPrivilegeCount == 0)
	{
		SetLastError(ERROR_INVALID_PARAMETER);
		return FALSE;
	}

	HANDLE hHeap = GetProcessHeap();
	const DWORD cbState = sizeof(TOKEN_PRIVILEGES) + (dwPrivilegeCount - 1) * sizeof(LUID_AND_ATTRIBUTES);
	PTOKEN_PRIVILEGES pNewState = static_cast<PTOKEN_PRIVILEGES>(HeapAlloc(hHeap, HEAP_ZERO_MEMORY, cbState));
	if (pNewState == NULL)
	{
		SetLastError(ERROR_NOT_ENOUGH_MEMORY);
		return FALSE;
	}

	PTOKEN_PRIVILEGES pPrevState = NULL;
	if (ppPreviousState != NULL)
	{
		pPrevState = static_cast<PTOKEN_PRIVILEGES>(HeapAlloc(hHeap, HEAP_ZERO_MEMORY, cbState));
		if (pPrevState == NULL)
		{
			HeapFree(hHeap, 0, pNewState);
			SetLastError(ERROR_NOT_ENOUGH_MEMORY);
			return FALSE;
		}
	}

	pNewState->PrivilegeCount = dwPrivilegeCount;
	for (DWORD i = 0; i < dwPrivilegeCount; ++i)
	{
		if (lpszPrivileges[i] == NULL ||
			!LookupPrivilegeValue(NULL, lpszPrivileges[i], &pNewState->Privileges[i].Luid))
		{
			DWORD dwErr = (lpszPrivileges[i] == NULL) ? ERROR_INVALID_PARAMETER : GetLastError();
			TRACE_PRINT1("LookupPrivilegeValue failed: %#x\n", dwErr);
			if (pPrevState != NULL) HeapFree(hHeap, 0, pPrevState);
			HeapFree(hHeap, 0, pNewState);
			SetLastError(dwErr);
			return FALSE;
		}
		pNewState->Privileges[i].Attributes = bEnablePrivilege ? SE_PRIVILEGE_ENABLED : 0;
	}

	DWORD cbReturnLength = 0;
	BOOL ok = AdjustTokenPrivileges(
		hToken,
		FALSE,
		pNewState,
		(pPrevState != NULL) ? cbState : 0,
		pPrevState,
		(pPrevState != NULL) ? &cbReturnLength : NULL);
	DWORD dwErr = GetLastError();

	HeapFree(hHeap, 0, pNewState);

	// AdjustTokenPrivileges returns TRUE even when some or all privileges were not assigned.
	if (!ok || dwErr == ERROR_NOT_ALL_ASSIGNED)
	{
		if (dwErr == ERROR_SUCCESS)
		{
			dwErr = ERROR_NOT_ALL_ASSIGNED;
		}
		TRACE_PRINT1("AdjustTokenPrivileges failed: %#x\n", dwErr);
		if (pPrevState != NULL)
		{
			// Roll back any partial changes if multiple privileges were requested.
			if (ok && pPrevState->PrivilegeCount > 0)
			{
				AdjustTokenPrivileges(hToken, FALSE, pPrevState, 0, NULL, NULL);
			}
			HeapFree(hHeap, 0, pPrevState);
		}
		SetLastError(dwErr);
		return FALSE;
	}

	if (ppPreviousState != NULL)
	{
		*ppPreviousState = pPrevState;
	}
	return TRUE;
}

// RAII guard for temporarily enabling privileges on the current process (or thread) token
// without leaking handles or clobbering already-enabled privileges.
class ScopedPrivileges
{
public:
	ScopedPrivileges(const LPCWSTR* lpszPrivileges, DWORD dwCount) noexcept
	{
		// TOKEN_QUERY is required by AdjustTokenPrivileges when capturing PreviousState.
		if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &m_hToken))
		{
			m_dwError = GetLastError();
			TRACE_PRINT1("OpenProcessToken(TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY) failed: %#x\n", m_dwError);
			return;
		}

		if (!SetPrivileges(m_hToken, lpszPrivileges, dwCount, TRUE, &m_pPrevState))
		{
			m_dwError = GetLastError();
			CloseHandle(m_hToken);
			m_hToken = NULL;
			return;
		}

		m_bActive = TRUE;
	}

	~ScopedPrivileges() noexcept
	{
		if (m_pPrevState != NULL)
		{
			if (m_hToken != NULL && m_pPrevState->PrivilegeCount > 0)
			{
				AdjustTokenPrivileges(m_hToken, FALSE, m_pPrevState, 0, NULL, NULL);
			}
			HeapFree(GetProcessHeap(), 0, m_pPrevState);
		}
		if (m_hToken != NULL)
		{
			CloseHandle(m_hToken);
		}
	}

	ScopedPrivileges(const ScopedPrivileges&) = delete;
	ScopedPrivileges& operator=(const ScopedPrivileges&) = delete;
	ScopedPrivileges(ScopedPrivileges&&) = delete;
	ScopedPrivileges& operator=(ScopedPrivileges&&) = delete;

	BOOL Succeeded() const noexcept { return m_bActive; }
	DWORD Error() const noexcept { return m_dwError; }

private:
	HANDLE m_hToken = NULL;
	PTOKEN_PRIVILEGES m_pPrevState = NULL;
	BOOL m_bActive = FALSE;
	DWORD m_dwError = ERROR_SUCCESS;
};

_Must_inspect_result_
_Success_(return != INVALID_HANDLE_VALUE)
static HANDLE getDeviceHandleInternal(_In_ HANDLE hClientProcess, _In_ LPCWSTR SymbolicLink, _Out_ _On_failure_(_Out_range_(1,MAXDWORD)) DWORD *pdwError) noexcept
{
	HANDLE hFile = INVALID_HANDLE_VALUE;
	HANDLE hFileDup;
	BOOL bResult;
	*pdwError = ERROR_SUCCESS;
#define SYMBOLIC_LINK_PREFIX (L"\\\\.\\Global\\" NPF_DEVICE_NAMES_PREFIX)
	static const size_t SYMBOLIC_LINK_PREFIX_LEN = wcslen(SYMBOLIC_LINK_PREFIX);

	if (0 != _wcsnicmp(SymbolicLink, SYMBOLIC_LINK_PREFIX, SYMBOLIC_LINK_PREFIX_LEN)
			|| NULL != wcsstr(SymbolicLink, L".."))
	{
		*pdwError = ERROR_BAD_PATHNAME;
		return INVALID_HANDLE_VALUE;
	}

	hFile = CreateFileW(SymbolicLink, GENERIC_WRITE | GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, 0);
	TRACE_PRINT1("Original handle: %08p.\n", hFile);
	if (hFile == INVALID_HANDLE_VALUE)
	{
		*pdwError = GetLastError();
		TRACE_PRINT1("CreateFileW failed, GLE=%d.\n", *pdwError);
		return INVALID_HANDLE_VALUE;
	}

	bResult = DuplicateHandle(GetCurrentProcess(),
		hFile,
		hClientProcess,
		&hFileDup,
		GENERIC_WRITE | GENERIC_READ,
		FALSE,
		// hFile will be closed regardless of error:
		DUPLICATE_CLOSE_SOURCE);

	if (!bResult)
	{
		*pdwError = GetLastError();
		TRACE_PRINT1("DuplicateHandle failed, GLE=%d.\n", *pdwError);
		hFileDup = INVALID_HANDLE_VALUE;
	}
	else
	{
		TRACE_PRINT1("Duplicated handle: %08p.\n", hFileDup);
	}
	return hFileDup;
}

// Windows pipe names are limited to 256 chars total (including "\\.\pipe\").
#define PIPE_PREFIX "\\\\.\\pipe\\"
#define MAX_PIPE_NAME_LEN 256
#define MAX_PIPE_NAME_PART_LEN (MAX_PIPE_NAME_LEN - sizeof(PIPE_PREFIX) + 1)

BOOL createPipe(LPCSTR pipeName) noexcept
{
	BOOL   fConnected = FALSE;
	CHAR lpszPipename[MAX_PIPE_NAME_LEN + 1];

	if (pipeName == NULL || pipeName[0] == '\0')
	{
		TRACE_PRINT("Invalid empty pipe name\n");
		return FALSE;
	}
	if (g_sourcePID <= 0)
	{
		TRACE_PRINT("Invalid source PID\n");
		return FALSE;
	}


	size_t nameLen = strnlen(pipeName, MAX_PIPE_NAME_LEN);
	if (nameLen >= MAX_PIPE_NAME_PART_LEN || strpbrk(pipeName, "\\/") != NULL)
	{
		TRACE_PRINT("Pipe name too long or contains path separators\n");
		return FALSE;
	}

	if (sprintf_s(&lpszPipename[0], sizeof(lpszPipename), PIPE_PREFIX "%s", pipeName) < 0)
	{
		TRACE_PRINT("Failed to format pipe name\n");
		return FALSE;
	}

	BOOL result = FALSE;
	HANDLE hHeap = GetProcessHeap();
	HANDLE hProc = NULL;
	HANDLE hClientToken = NULL;
	HANDLE hServerToken = NULL;
	PACL pDacl = NULL;
	PACL pSacl = NULL;
	SECURITY_DESCRIPTOR sd = {};
	SECURITY_ATTRIBUTES sa = {};

	do {
		{
			// Best-effort SeDebugPrivilege so OpenProcess works across different user SIDs
			// (e.g., OTS UAC). Do not fail if the helper itself lacks SeDebugPrivilege.
			const LPCWSTR privs[] = { SE_DEBUG_NAME };
			ScopedPrivileges debugPriv(privs, 1); // best-effort; OpenProcess still runs if not held
			hProc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, g_sourcePID);
		}

		if (hProc == NULL)
		{
			TRACE_PRINT1("OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION) failed: %#x\n", GetLastError());
			break;
		}

		if (!OpenProcessToken(hProc, TOKEN_QUERY, &hClientToken))
		{
			TRACE_PRINT1("OpenProcessToken(client, TOKEN_QUERY) failed: %#x\n", GetLastError());
			break;
		}

		struct {
			TOKEN_USER tokenUser;
			BYTE buffer[SECURITY_MAX_SID_SIZE];
		} clientUserBuf{}, serverUserBuf{};
		DWORD dwTokenSize = 0;

		if (!GetTokenInformation(hClientToken, TokenUser, &clientUserBuf.tokenUser, sizeof(clientUserBuf), &dwTokenSize) ||
				clientUserBuf.tokenUser.User.Sid == nullptr ||
				!IsValidSid(clientUserBuf.tokenUser.User.Sid))
		{
			TRACE_PRINT1("GetTokenInformation(client) failed: %#x\n", GetLastError());
			break;
		}
		CloseHandle(hClientToken);
		hClientToken = NULL;

		if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hServerToken) ||
				!GetTokenInformation(hServerToken, TokenUser, &serverUserBuf.tokenUser, sizeof(serverUserBuf), &dwTokenSize) ||
				serverUserBuf.tokenUser.User.Sid == nullptr ||
				!IsValidSid(serverUserBuf.tokenUser.User.Sid))
		{
			TRACE_PRINT1("GetTokenInformation(server) failed: %#x\n", GetLastError());
			break;
		}
		CloseHandle(hServerToken);
		hServerToken = NULL;

		if (!InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION))
		{
			TRACE_PRINT1("InitializeSecurityDescriptor failed: %#x\n", GetLastError());
			break;
		}

		// DACL: Grant the server's own SID full control (needed for subsequent instances),
		// and grant the client SID only read/write (no FILE_CREATE_PIPE_INSTANCE / WRITE_DAC).
		PSID pServerSid = serverUserBuf.tokenUser.User.Sid;
		PSID pClientSid = clientUserBuf.tokenUser.User.Sid;
		BOOL sameSid = EqualSid(pServerSid, pClientSid);

		DWORD cbDacl = sizeof(ACL) + (sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD)) + GetLengthSid(pServerSid);
		if (!sameSid)
		{
			cbDacl += (sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD)) + GetLengthSid(pClientSid);
		}

		pDacl = static_cast<PACL>(HeapAlloc(hHeap, 0, cbDacl));
		if (pDacl == NULL || !InitializeAcl(pDacl, cbDacl, ACL_REVISION))
		{
			TRACE_PRINT1("InitializeAcl(DACL) failed: %#x\n", GetLastError());
			break;
		}

		if (!AddAccessAllowedAce(pDacl, ACL_REVISION, FILE_ALL_ACCESS, pServerSid))
		{
			TRACE_PRINT1("AddAccessAllowedAce(server) failed: %#x\n", GetLastError());
			break;
		}

		// FILE_GENERIC_WRITE includes FILE_CREATE_PIPE_INSTANCE, so be more specific
		if (!sameSid && !AddAccessAllowedAce(pDacl, ACL_REVISION,
					FILE_READ_DATA |
					FILE_WRITE_DATA |
					FILE_READ_ATTRIBUTES |
					FILE_WRITE_ATTRIBUTES |
					READ_CONTROL |
					SYNCHRONIZE, pClientSid))
		{
			TRACE_PRINT1("AddAccessAllowedAce(client) failed: %#x\n", GetLastError());
			break;
		}

		if (!SetSecurityDescriptorDacl(&sd, TRUE, pDacl, FALSE))
		{
			TRACE_PRINT1("SetSecurityDescriptorDacl failed: %#x\n", GetLastError());
			break;
		}

		// SACL: Enforce Medium Mandatory Integrity Level to block Low-IL / AppContainer sandboxes.
		// If necessary, we may choose to lift this requirement in the future,
		// pending a full security evaluation.
		SID mediumLabelSid = { SID_REVISION, 1, SECURITY_MANDATORY_LABEL_AUTHORITY, { SECURITY_MANDATORY_MEDIUM_RID } };
		DWORD cbSacl = sizeof(ACL) + sizeof(SYSTEM_MANDATORY_LABEL_ACE) - sizeof(DWORD) + GetLengthSid(&mediumLabelSid);
		pSacl = static_cast<PACL>(HeapAlloc(hHeap, 0, cbSacl));
		if (pSacl == NULL || !InitializeAcl(pSacl, cbSacl, ACL_REVISION) ||
				!AddMandatoryAce(pSacl, ACL_REVISION, 0, SYSTEM_MANDATORY_LABEL_NO_WRITE_UP | SYSTEM_MANDATORY_LABEL_NO_READ_UP, &mediumLabelSid) ||
				!SetSecurityDescriptorSacl(&sd, TRUE, pSacl, FALSE))
		{
			TRACE_PRINT1("Mandatory label setup failed: %#x\n", GetLastError());
			break;
		}
		result = TRUE;
	} while (FALSE);
	if (!result) {
		goto cleanup;
	}

	BOOL isFirstInstance = TRUE;
	sa = { sizeof sa, &sd, FALSE };
	// The main loop creates an instance of the named pipe and
	// then waits for a client to connect to it. When the client
	// connects, a thread is created to handle communications
	// with that client, and this loop is free to wait for the
	// next client connect request. It is an infinite loop.

	result = FALSE;
	{
		// SeDebugPrivilege is set for the process while handling clients in
		// order to be able to call DuplicateHandle(). If we want to enable it
		// only in a more narrow scope, we will have to deal with thread
		// concurrency issues.
		const LPCWSTR debugprivs[] = { SE_DEBUG_NAME };
		ScopedPrivileges debugPriv(debugprivs, 1);
		for (;;)
		{
			TRACE_PRINT1("\nPipe Server: Main thread awaiting client connection on %s\n", lpszPipename);
			HANDLE hPipe = INVALID_HANDLE_VALUE;
			{
				const LPCWSTR securityprivs[] = { SE_SECURITY_NAME };
				ScopedPrivileges securityPriv(securityprivs, 1);
				const DWORD openMode = PIPE_ACCESS_DUPLEX | (isFirstInstance ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0);
				hPipe = CreateNamedPipeA(
						&lpszPipename[0],             // pipe name
						openMode,
						PIPE_REJECT_REMOTE_CLIENTS |
						PIPE_TYPE_MESSAGE |       // message type pipe
						PIPE_READMODE_MESSAGE |   // message-read mode
						PIPE_WAIT,                // blocking mode
						PIPE_UNLIMITED_INSTANCES, // max. instances
						RESPONSE_SIZE,            // output buffer size
						REQUEST_SIZE,             // input buffer size
						0,                        // client time-out
						&sa);                    // default security attribute
			}

			if (hPipe == INVALID_HANDLE_VALUE)
			{
				TRACE_PRINT1("CreateNamedPipe failed, GLE=%d.\n", GetLastError());
				goto cleanup;
			}
			isFirstInstance = FALSE;

			fConnected = ConnectNamedPipe(hPipe, NULL) ? TRUE : (GetLastError() == ERROR_PIPE_CONNECTED);

			if (fConnected)
			{
				InterlockedIncrement(&g_ThreadCounter);
				unsigned int threadId = 0;
				// Create a thread for this client.
				HANDLE hThread = (HANDLE)_beginthreadex(
						NULL,              // no security attribute
						0,                 // default stack size
						InstanceThread,    // thread proc
						hPipe,             // thread parameter
						0,                 // not suspended
						&threadId);      // returns thread ID

				if (hThread == NULL)
				{
					TRACE_PRINT1("CreateThread failed, GLE=%d.\n", GetLastError());
					InterlockedDecrement(&g_ThreadCounter);
					CloseHandle(hPipe);
					goto cleanup;
				}
				CloseHandle(hThread);
			}
			else
			{
				CloseHandle(hPipe);
			}
		}
	}

	result = TRUE;

cleanup:
	if (hServerToken != NULL) CloseHandle(hServerToken);
	if (hClientToken != NULL) CloseHandle(hClientToken);
	if (hProc != NULL) CloseHandle(hProc);
	if (pSacl != NULL) HeapFree(hHeap, 0, pSacl);
	if (pDacl != NULL) HeapFree(hHeap, 0, pDacl);
	return result;
}

unsigned int __stdcall InstanceThread(void *lpvParam)
// This routine is a thread processing function to read from and reply to a client
// via the open pipe connection passed from the main loop. Note this allows
// the main loop to continue executing, potentially creating more threads of
// of this procedure to run concurrently, depending on the number of incoming
// client connections.
{
	HANDLE hHeap      = GetProcessHeap();
	NPCAP_HELPER_REQUEST Request = {};
	NPCAP_HELPER_RESPONSE Reply = {};

	DWORD cbBytesRead = 0, cbWritten = 0;
	DWORD dwRet = ERROR_SUCCESS;
	BOOL fSuccess = FALSE;
	HANDLE hPipe = INVALID_HANDLE_VALUE;
	HANDLE hClientProcess = INVALID_HANDLE_VALUE;
	TRACE_ENTER("InstanceThread");

	// Do some extra error checking since the app will keep running even if this
	// thread fails.

	if (lpvParam == NULL)
	{
		TRACE_PRINT( "\nERROR - Pipe Server Failure:\n");
		TRACE_PRINT( "   InstanceThread got an unexpected NULL value in lpvParam.\n");
		TRACE_PRINT( "   InstanceThread exiting.\n");
		dwRet = ERROR_INVALID_PARAMETER;
		goto thread_exit;
	}

	// Print verbose messages. In production code, this should be for debugging only.
	TRACE_PRINT("InstanceThread created, receiving and processing messages.\n");

	// The thread's parameter is a handle to a pipe object instance.

	hPipe = lpvParam;
	if (hPipe == INVALID_HANDLE_VALUE)
	{
		dwRet = ERROR_INVALID_PARAMETER;
		goto thread_exit;
	}

	// Get PID and handle to client process.
	// The process itself may not be running as the same user that we allowed
	// to access the pipe, but that is okay. We want to allow that sort of
	// impersonation/delegation.
	do {
		ULONG clientPID = 0;
		if (!GetNamedPipeClientProcessId(hPipe, &clientPID))
		{
			dwRet = GetLastError();
			goto thread_exit;
		}
		if (clientPID == 0) {
			dwRet = ERROR_INVALID_HANDLE;
			goto thread_exit;
		}
		const LPCWSTR privs[] = { SE_DEBUG_NAME };
		ScopedPrivileges debugPriv(privs, 1);
		hClientProcess = OpenProcess(PROCESS_DUP_HANDLE, FALSE, clientPID);
		if (hClientProcess == NULL)
		{
			dwRet = GetLastError();
			goto thread_exit;
		}
	} while (0);

	// Loop until done reading
	while (1)
	{
		memset(&Request, 0, sizeof(Request));
		// Read client requests from the pipe. This simplistic code only allows messages
		// up to REQUEST_SIZE characters in length.
		fSuccess = ReadFile(
			hPipe,        // handle to pipe
			&Request,    // buffer to receive data
			sizeof(Request), // size of buffer
			&cbBytesRead, // number of bytes read
			NULL);        // not overlapped I/O

		if (!fSuccess || cbBytesRead == 0)
		{
			if (GetLastError() == ERROR_BROKEN_PIPE)
			{
				TRACE_PRINT("InstanceThread: client disconnected.\n");
			}
			else
			{
				TRACE_PRINT1("InstanceThread ReadFile failed, GLE=%d.\n", GetLastError());
			}
			break;
		}

		// Validate incoming message size
		if (cbBytesRead < offsetof(NPCAP_HELPER_REQUEST, deviceName) ||
				Request.requestSize > sizeof(NPCAP_HELPER_REQUEST) ||
				cbBytesRead != Request.requestSize ||
				wcsnlen(&Request.deviceName[0], _countof(Request.deviceName)) >= _countof(Request.deviceName)) {
			Reply.version = NPCAP_HELPER_PROTOCOL_VERSION;
			Reply.responseSize = RESPONSE_SIZE;
			Reply.handle = HANDLE_TO_WIRE(INVALID_HANDLE_VALUE);
			Reply.status = ERROR_BAD_LENGTH;
		}
		else {
			// Process the incoming message.
			GetAnswerToRequest(hClientProcess, &Request, &Reply);
		}

		// Write the reply to the pipe.
		fSuccess = WriteFile(
			hPipe,        // handle to pipe
			&Reply,     // buffer to write from
			sizeof(Reply), // number of bytes to write
			&cbWritten,   // number of bytes written
			NULL);        // not overlapped I/O

		if (!fSuccess || sizeof(Reply) != cbWritten)
		{
			TRACE_PRINT1("InstanceThread WriteFile failed, GLE=%d.\n", GetLastError());
			break;
		}
	}

thread_exit:
	if (hClientProcess != INVALID_HANDLE_VALUE && hClientProcess != NULL)
	{
		CloseHandle(hClientProcess);
	}

	if (hPipe != INVALID_HANDLE_VALUE)
	{
		// Flush the pipe to allow the client to read the pipe's contents
		// before disconnecting. Then disconnect the pipe, and close the
		// handle to this pipe instance.

		FlushFileBuffers(hPipe);
		DisconnectNamedPipe(hPipe);
		CloseHandle(hPipe);
	}

	TRACE_EXIT("InstanceThread");
	terminateSelf();
	return dwRet;
}

_Use_decl_annotations_
VOID GetAnswerToRequest( HANDLE hClientProcess, const NPCAP_HELPER_REQUEST *pRequest,
						NPCAP_HELPER_RESPONSE *pReply) noexcept
{
	pReply->version = NPCAP_HELPER_PROTOCOL_VERSION;
	pReply->responseSize = RESPONSE_SIZE;
	pReply->handle = HANDLE_TO_WIRE(INVALID_HANDLE_VALUE);

	if (pRequest->version != NPCAP_HELPER_PROTOCOL_VERSION) {
		pReply->status = RPC_S_INVALID_VERS_OPTION;
	}
	else if (pRequest->operation != NPCAP_HELPER_REQUEST_OP_HANDLE) {
		pReply->status = RPC_S_CANNOT_SUPPORT;
	}
	else {
		pReply->handle = HANDLE_TO_WIRE(getDeviceHandleInternal(
					hClientProcess, &pRequest->deviceName[0],
					&pReply->status));
	}
}

int main(int argc, char* argv[])
{
	char *pipeName = NULL;
	if (argc != 3)
	{
		return -1;
	}

	pipeName = argv[1];
	_set_errno(0);
	unsigned long pidarg = strtoul(argv[2], nullptr, 0);
	if (errno != 0 || pidarg == 0 || pidarg >= MAXDWORD) {
		return -2;
	}
	g_sourcePID = static_cast<DWORD>(pidarg);

	createPipe(pipeName);

	return 0;
}

