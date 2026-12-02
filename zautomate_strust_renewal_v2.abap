*&---------------------------------------------------------------------*
*& Report ZAUTOMATE_STRUST_RENEWAL
*&---------------------------------------------------------------------*
*& Loops through the staged PSE files in the transport layer, updates the
*& matching STRUST database records and distributes them.
*&---------------------------------------------------------------------*
REPORT zautomate_strust_renewal.

PARAMETERS:
"  p_test AS CHECKBOX DEFAULT 'X'.   " dry run: list/check files, change nothing
  p_test AS CHECKBOX DEFAULT ''.   " dry run disabled, makes changes when run
  
" DIR_NAME of EPS_GET_DIRECTORY_LISTING is typed (EPSF-EPSDIRNAM, CHAR 60).
" A STRING here is what caused CALL_FUNCTION_CONFLICT_TYPE.
DATA: lv_staging_dir TYPE epsf-epsdirnam VALUE '/usr/sap/trans/certs',
      lt_file_list   TYPE STANDARD TABLE OF epsfili,
      ls_file        TYPE epsfili,
      ls_other       TYPE epsfili,
      lv_file_path   TYPE string,
      lv_pse_xstr    TYPE xstring,
      lv_fname       TYPE rlgrap-filename,
      lv_psename     TYPE ssf_pse_h-filename,
      lv_up_this     TYPE string,
      lv_up_other    TYPE string,
      lv_dup         TYPE abap_bool,
      lv_ok          TYPE i,
      lv_failed      TYPE i,
      lv_skipped     TYPE i.

START-OF-SELECTION.

  WRITE: / '=== Bulk STRUST database synchronization ==='.
  WRITE: / 'Staging directory:', lv_staging_dir.
  IF p_test = 'X'.
    WRITE: / '*** DRY RUN - no database changes will be made ***'.
  ENDIF.

  " 1. Read the staging directory
  CALL FUNCTION 'EPS_GET_DIRECTORY_LISTING'
    EXPORTING
      dir_name               = lv_staging_dir
    TABLES
      dir_list               = lt_file_list
    EXCEPTIONS
      invalid_eps_subdir     = 1
      sap_g_set_user_col_err = 2
      eps_is_not_directory   = 3
      eps_directory_empty    = 4
      OTHERS                 = 5.

  IF sy-subrc <> 0.
    WRITE: / 'ERROR: cannot read directory or it is empty. SUBRC =', sy-subrc.
    RETURN.
  ENDIF.

  " 2. Process every *.pse file (CP is case-insensitive)
  LOOP AT lt_file_list INTO ls_file.

    IF NOT ls_file-name CP '*.pse'.
      CONTINUE.
    ENDIF.

    " Skip the generated baseline file(s)
    IF ls_file-name CP 'SSL_RENEW*'.
      CONTINUE.
    ENDIF.

    " Case-twin protection: SAPSSLS.PSE and SAPSSLS.pse are the same PSE.
    " If the all-uppercase variant has a twin, skip it and use the other one.
    lv_up_this = ls_file-name.
    TRANSLATE lv_up_this TO UPPER CASE.
    lv_dup = abap_false.

    IF ls_file-name = lv_up_this.
      LOOP AT lt_file_list INTO ls_other WHERE name <> ls_file-name.
        lv_up_other = ls_other-name.
        TRANSLATE lv_up_other TO UPPER CASE.
        IF lv_up_other = lv_up_this.
          lv_dup = abap_true.
          EXIT.
        ENDIF.
      ENDLOOP.
    ENDIF.

    IF lv_dup = abap_true.
      WRITE: / 'Skipping', ls_file-name, '(case-duplicate of another file)'.
      lv_skipped = lv_skipped + 1.
      CONTINUE.
    ENDIF.

    CONCATENATE lv_staging_dir '/' ls_file-name INTO lv_file_path.
    lv_fname   = lv_file_path.
    lv_psename = ls_file-name.

    WRITE: / '--------------------------------------------------------'.
    WRITE: / 'Staging file:', ls_file-name.
    WRITE: / 'Target PSE  :', lv_psename.

    " 3. Read the binary payload
    CLEAR lv_pse_xstr.
    OPEN DATASET lv_file_path FOR INPUT IN BINARY MODE.
    IF sy-subrc <> 0.
      WRITE: / '  -> ERROR: file not accessible at OS level.'.
      lv_failed = lv_failed + 1.
      CONTINUE.
    ENDIF.

    READ DATASET lv_file_path INTO lv_pse_xstr.
    CLOSE DATASET lv_file_path.

    IF xstrlen( lv_pse_xstr ) = 0.
      WRITE: / '  -> ERROR: file is empty.'.
      lv_failed = lv_failed + 1.
      CONTINUE.
    ENDIF.

    WRITE: / '  -> size:', xstrlen( lv_pse_xstr ), 'bytes'.

    IF p_test = 'X'.
      WRITE: / '  -> dry run, not stored.'.
      CONTINUE.
    ENDIF.

    " 4. Store into the database
    CALL FUNCTION 'SSFPSE_STORE'
      EXPORTING
        fname             = lv_fname
        psename           = lv_psename
        b_cleanup         = 'X'
        b_distribute      = 'X'
      EXCEPTIONS
        file_load_failed  = 1
        storing_failed    = 2
        authority_missing = 3
        OTHERS            = 4.

    IF sy-subrc <> 0.
      WRITE: / '  -> ERROR: SSFPSE_STORE failed. SUBRC =', sy-subrc.
      lv_failed = lv_failed + 1.
    ELSE.
      WRITE: / '  -> SSFPSE_STORE returned 0 (content not verified).'.
      lv_ok = lv_ok + 1.
    ENDIF.

  ENDLOOP.

  SKIP.
  WRITE: / '========================================================'.
  WRITE: / 'Stored:', lv_ok, ' Failed:', lv_failed, ' Skipped:', lv_skipped.
