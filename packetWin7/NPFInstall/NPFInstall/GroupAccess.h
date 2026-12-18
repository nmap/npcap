#pragma once

BOOL RemoveAUFromNpcapDeviceClass(DWORD *errorOut);
BOOL ConfigureNpcapUsersSecurity(DWORD *errorOut, BOOL bAdminOnly);
BOOL ScheduleAURemovalTask();
BOOL DeleteAURemovalTask();
