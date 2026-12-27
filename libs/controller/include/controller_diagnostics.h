/*
 * @Author: DI JUNKUN
 * @Date: 2026-10-30
 * Copyright (c) 2026 by DI JUNKUN, All Rights Reserved.
 */

#ifndef _CONTROLLER_DIAGNOSTICS_H_
#define _CONTROLLER_DIAGNOSTICS_H_

#include <minirtc.h>
#include <string>

namespace crossdesk {
void InitializeControllerDiagnostics(const std::string &directory,
                                     MiniRtcLogLevel level = MiniRtcLogInfo);
void WriteControllerDiagnostic(const std::string &message) noexcept;
}

#endif
