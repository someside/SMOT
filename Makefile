# SMOT | Windows / MinGW-w64 / GNU Make
# Run from the repository root in PowerShell or Command Prompt.
.DEFAULT_GOAL := all
SHELL := cmd.exe
.SHELLFLAGS := /D /C

CXX = g++
WINDRES ?= windres
CPPFLAGS ?=
CXXFLAGS ?= -std=c++17 -O2 -Wall -Wextra -finput-charset=UTF-8
LDFLAGS ?=
COMMON_LIBS := -lbcrypt -lws2_32 -pthread
GUI_FLAGS := -DUNICODE -D_UNICODE -municode -mwindows
GUI_LIBS := -lcomdlg32 -lgdi32 -luser32 -lole32 -luuid
BUILD := build
TEST_DIR := $(BUILD)/tests

APP_EXES := $(addprefix $(BUILD)/,sender.exe receiver.exe keygen.exe smot.exe)
TEST_SOURCES := bigint/test_bigint.cpp \
    sm3/test_sm3.cpp sm3/test_hmac.cpp sm3/test_hkdf.cpp \
    sm2/test_sm2.cpp sm4/test_gcm.cpp \
    auth/test_psk.cpp auth/test_auth.cpp auth/test_channel.cpp \
    ot/test_ot.cpp ot/test_codec.cpp ot/test_payload.cpp \
    ot/test_ot_n.cpp ot/test_transfer.cpp
TEST_EXES := $(addprefix $(TEST_DIR)/,$(notdir $(TEST_SOURCES:.cpp=.exe)))

.PHONY: all gui cli tests test clean
all: gui cli
gui: $(BUILD)/smot.exe
cli: $(BUILD)/sender.exe $(BUILD)/receiver.exe $(BUILD)/keygen.exe
tests: $(TEST_EXES)

$(BUILD):
	@if not exist "build" mkdir "build"

$(TEST_DIR): | $(BUILD)
	@if not exist "build\tests" mkdir "build\tests"

# Compile each entry point independently; header dependencies are tracked.
$(BUILD)/sender.exe: app/sender.cpp | $(BUILD)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -MMD -MP -MF $(@:.exe=.d) -MT $@ $< -o $@ $(LDFLAGS) $(COMMON_LIBS)

$(BUILD)/receiver.exe: app/receiver.cpp | $(BUILD)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -MMD -MP -MF $(@:.exe=.d) -MT $@ $< -o $@ $(LDFLAGS) $(COMMON_LIBS)

$(BUILD)/keygen.exe: app/keygen.cpp | $(BUILD)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) -MMD -MP -MF $(@:.exe=.d) -MT $@ $< -o $@ $(LDFLAGS) -lbcrypt

$(BUILD)/smot_res.o: gui/smot.rc gui/smot.manifest | $(BUILD)
	$(WINDRES) -I gui -i $< -O coff -o $@

$(BUILD)/smot.exe: gui/main.cpp $(BUILD)/smot_res.o | $(BUILD)
	$(CXX) $(CPPFLAGS) $(CXXFLAGS) $(GUI_FLAGS) -MMD -MP -MF $(@:.exe=.d) -MT $@ gui/main.cpp $(BUILD)/smot_res.o -o $@ $(LDFLAGS) $(COMMON_LIBS) $(GUI_LIBS)

# One executable per test source. Keep assert() enabled.
define TEST_RULE
$(TEST_DIR)/$(notdir $(1:.cpp=.exe)): $(1) | $(TEST_DIR)
	$$(CXX) $$(CPPFLAGS) $$(CXXFLAGS) -UNDEBUG -MMD -MP -MF $$(@:.exe=.d) -MT $$@ $$< -o $$@ $$(LDFLAGS) $$(COMMON_LIBS)
endef
$(foreach src,$(TEST_SOURCES),$(eval $(call TEST_RULE,$(src))))

# Run sequentially, stopping on the first nonzero exit status.
# Use the build directory as the working directory for temporary test files.
test: tests
	@cd /d build\tests && .\test_bigint.exe
	@cd /d build\tests && .\test_sm3.exe
	@cd /d build\tests && .\test_hmac.exe
	@cd /d build\tests && .\test_hkdf.exe
	@cd /d build\tests && .\test_sm2.exe
	@cd /d build\tests && .\test_gcm.exe
	@cd /d build\tests && .\test_psk.exe
	@cd /d build\tests && .\test_auth.exe
	@cd /d build\tests && .\test_channel.exe
	@cd /d build\tests && .\test_ot.exe
	@cd /d build\tests && .\test_codec.exe
	@cd /d build\tests && .\test_payload.exe
	@cd /d build\tests && .\test_ot_n.exe
	@cd /d build\tests && .\test_transfer.exe
	@echo All selected test programs completed successfully.

# Close all SMOT programs before cleaning or rebuilding.
clean:
	@if exist "build" rmdir /s /q "build"

-include $(APP_EXES:.exe=.d) $(TEST_EXES:.exe=.d)
