#CXX=clang++
CXX = g++

# ---------------- Optional tamper detection / MAC verification ----------------
# Default builds omit tamper-detection support. Add -DTAMPER_DETECT through
# CXXFLAGS to compile the MAC verification code and link its key/hash helpers:
# The eauditd-tamper target below passes this flag for the full build.
TAMPER_SRCS :=
TAMPER_DEPS :=
TAMPER_LIBS :=

ifneq ($(filter -DTAMPER_DETECT,$(CXXFLAGS)),)
  TAMPER_SRCS += computehash.C
  TAMPER_DEPS += libkeygen.so
  TAMPER_LIBS += -L. -lkeygen -lssl -lcrypto -Wl,-rpath,'$$ORIGIN'
endif

# ***************** YOU SHOULD NOT SET CXXFLAGS IN THIS FILE *****************
MCXXFLAGS := -g -std=c++2a -Wall -O2 -DREC_ONLY_HOST $(CXXFLAGS)
THREAD_FLAGS := -pthread
MCXXFLAGS += $(THREAD_FLAGS)

IDIR = -I lib/

# ---------------- Sources ----------------
BASE_SRCS = eaudit.C eauditd.C cgroup_v2.C eParser.C prthelper.C \
            eConsumer.C ePrinter.C eRecorder.C RecOnlyHost.C

SRCS = $(BASE_SRCS) $(TAMPER_SRCS)

OBJS  = $(SRCS:%.C=%.o)
POBJS = $(SRCS:%.C=%.po)

DEPDIR := .d
$(shell mkdir -p $(DEPDIR) >/dev/null)
DEPFLAGS = -MT $@ -MMD -MP -MF $(DEPDIR)/$*.Td

COMPILE.c = $(CC) $(DEPFLAGS) -c
COMPILE.C = $(CXX) $(DEPFLAGS) $(MCXXFLAGS) -c
POSTCOMPILE = @mv -f $(DEPDIR)/$*.Td $(DEPDIR)/$*.d && touch $@
POSTCOMPILE_PO = @mv -f $(DEPDIR)/$*.Tpd $(DEPDIR)/$*.pd && touch $@

# Disable default rules. It seems hard to ensure that our patterns rules
# fire, instead of the default rules.
.SUFFIXES:

include $(wildcard $(DEPDIR)/*.d) $(wildcard $(DEPDIR)/*.pd)

%.o: %.c $(DEPDIR)/%.d
	$(COMPILE.c) $(OUTPUT_OPTION) $<
	$(POSTCOMPILE)

%.o: %.C cxx_flags $(DEPDIR)/%.d
	$(COMPILE.C) $(IDIR) $(OUTPUT_OPTION) $<
	$(POSTCOMPILE)

%.po: %.C cxx_flags $(DEPDIR)/%.pd
	$(CXX) -MT $@ -MMD -MP -MF $(DEPDIR)/$*.Tpd $(MCXXFLAGS) -c \
		$(IDIR) -fpic $(OUTPUT_OPTION) $<
	$(POSTCOMPILE_PO)

$(DEPDIR)/%.d: ;
$(DEPDIR)/%.pd: ;
.PRECIOUS: $(DEPDIR)/%.d $(DEPDIR)/%.pd

.PHONY: force tamper calibrate-ring

cxx_flags: force
	@echo '$(MCXXFLAGS)' | tr " " '\n' | grep -v '^$$' | sort -u | diff -q $@ - || echo '$(MCXXFLAGS)' | tr " " '\n' | grep -v '^$$' | sort -u  > $@

# ---------------- Shared libs / binaries ----------------

libkeygen.so: keygen.c keygen.h
	$(CXX) -shared -march=native -fopenmp-simd -fPIC -O3 -maes -mpclmul -pthread -o libkeygen.so keygen.c

ecapd.so: ecapd.po cgroup_v2.po throttle_controller.po
	$(CXX) $(THREAD_FLAGS) -shared -o $@ $^

# Conditional keygen + OpenSSL linkage via $(TAMPER_DEPS) and $(TAMPER_LIBS)
eauditd.so: $(POBJS) $(TAMPER_DEPS)
	$(CXX) $(THREAD_FLAGS) -shared -o $@ $(POBJS) $(TAMPER_LIBS) $(IDIR)

eaudit: $(OBJS) $(TAMPER_DEPS)
	$(CXX) $(THREAD_FLAGS) -o $@ $^ $(TAMPER_LIBS) $(IDIR)

eauditd-tamper:
	$(MAKE) CXXFLAGS="$(CXXFLAGS) -DTAMPER_DETECT" all

all: ecapd.so eauditd.so eaudit

# ---------------- Tests of the throttling defense ----------------
tests/throttle_controller_test: tests/throttle_controller_test.C \
		throttle_controller.o cgroup_v2.o
	$(CXX) $(MCXXFLAGS) $(IDIR) -o $@ $^

tests/throttle_selftest: tests/throttle_selftest.C throttle_controller.o cgroup_v2.o
	$(CXX) $(MCXXFLAGS) $(IDIR) -o $@ $^

.PHONY: test selftest
test: tests/throttle_controller_test tests/throttle_selftest
	./tests/throttle_controller_test
	python3 -m unittest discover -s tests

# Needs root: acts on the real cgroup tree.
selftest: tests/throttle_selftest
	sudo ./tests/throttle_selftest

calibrate-ring: all
	./eval/calibrate_ring $(CALIBRATE_ARGS)

clean:
	rm -f cxx_flags eaudit eauditc *.o *.so *.po .d/*.d .d/*.pd \
		tests/throttle_controller_test tests/throttle_selftest
	make -s -C eval/postmark clean

fullclean: clean # DON"T USE unless you know how to rebuild hostlib.a
	rm hostlib.a
