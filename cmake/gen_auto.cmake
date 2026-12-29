# Generate all auto/ headers and sources from scheme.tlo.
# Usage: cmake -DTOOL=... -DTLO=... -DOUT_DIR=... -DGENS="skip-header|..." -P gen_auto.cmake
if(NOT DEFINED TOOL OR NOT DEFINED TLO OR NOT DEFINED OUT_DIR OR NOT DEFINED GENS)
  message(FATAL_ERROR "gen_auto.cmake requires TOOL, TLO, OUT_DIR and GENS")
endif()

string(REPLACE "|" ";" _gens "${GENS}")
set(_outputs)
foreach(_gen IN LISTS _gens)
  if(_gen MATCHES "-header$")
    string(REPLACE "-header" "" _base "${_gen}")
    set(_file "auto-${_base}.h")
  else()
    set(_file "auto-${_gen}.c")
  endif()
  execute_process(COMMAND "${TOOL}" -g "${_gen}" "${TLO}"
                  OUTPUT_FILE "${OUT_DIR}/${_file}"
                  RESULT_VARIABLE _rc)
  if(NOT _rc EQUAL 0)
    foreach(_cleanup IN LISTS _outputs)
      file(REMOVE "${OUT_DIR}/${_cleanup}")
    endforeach()
    file(REMOVE "${OUT_DIR}/${_file}")
    message(FATAL_ERROR "${TOOL} -g ${_gen} failed with exit code ${_rc}")
  endif()
  list(APPEND _outputs "${_file}")
endforeach()
