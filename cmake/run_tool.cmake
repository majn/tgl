# Run tl-parser -E and capture its output as scheme2.tl.
# Usage: cmake -DTOOL=... -DINPUT=... -DOUTPUT=... -P run_tool.cmake
if(NOT DEFINED TOOL OR NOT DEFINED INPUT OR NOT DEFINED OUTPUT)
  message(FATAL_ERROR "run_tool.cmake requires TOOL, INPUT and OUTPUT")
endif()

execute_process(COMMAND "${TOOL}" -E "${INPUT}"
                ERROR_FILE "${OUTPUT}"
                RESULT_VARIABLE _rc)
if(NOT _rc EQUAL 0)
  file(REMOVE "${OUTPUT}")
  message(FATAL_ERROR "${TOOL} -E failed with exit code ${_rc}")
endif()
