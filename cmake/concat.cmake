# Concatenate input files into one output file.
# Usage: cmake -DSRC_DIR=... -DOUT=... -DFILES="a|b|c" -P concat.cmake
if(NOT DEFINED SRC_DIR OR NOT DEFINED OUT OR NOT DEFINED FILES)
  message(FATAL_ERROR "concat.cmake requires SRC_DIR, OUT and FILES")
endif()

file(WRITE "${OUT}" "")
string(REPLACE "|" ";" _files "${FILES}")
foreach(_f IN LISTS _files)
  file(READ "${SRC_DIR}/${_f}" _data)
  file(APPEND "${OUT}" "${_data}")
endforeach()
