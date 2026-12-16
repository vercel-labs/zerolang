/**
 * xoracle: a read-only x86-64 decoder built on Zydis, for the third-decoder
 * cross-check.
 *
 * It reads one hex byte string per line from a file named on the command line and
 * writes what Zydis decodes, one instruction per line. It decodes bytes and reports
 * facts; it never assembles, patches, or produces an encoding.
 *
 * Wire format, first line:
 *   V \t <Zydis version as 8 hex digits>
 * then per input case, in input order:
 *   A \t <instruction count>
 *   <offset> \t <length> \t <mnemonic> \t <operand count> \t <operand> ...
 *     one such line per instruction, in address order
 *   R \t <reason>
 *     the bytes did not decode
 *   E \t <reason>
 *     the line was not hex bytes
 *
 * Operand tokens, only for explicit operands:
 *   r:<register>:<size in bits>:<1 when the name is ah, ch, dh or bh>
 *   m:<base or ->:<index or ->:<scale>:<displacement>:<size in bits>
 *   i:<signed value>:<unsigned 64-bit value as hex>
 *   x  any other operand kind
 *
 * Build: cc -O2 -o xoracle xoracle.c -lZydis
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <Zydis/Zydis.h>

static const char *register_name(ZydisRegister reg) {
  if (reg == ZYDIS_REGISTER_NONE) {
    return "-";
  }
  const char *name = ZydisRegisterGetString(reg);
  return name == ZYAN_NULL ? "-" : name;
}

static int is_high_byte(ZydisRegister reg) {
  return reg == ZYDIS_REGISTER_AH || reg == ZYDIS_REGISTER_CH || reg == ZYDIS_REGISTER_DH ||
         reg == ZYDIS_REGISTER_BH;
}

static void print_operand(const ZydisDecodedOperand *operand) {
  switch (operand->type) {
    case ZYDIS_OPERAND_TYPE_REGISTER:
      printf("r:%s:%u:%d", register_name(operand->reg.value), (unsigned)operand->size,
             is_high_byte(operand->reg.value));
      return;
    case ZYDIS_OPERAND_TYPE_MEMORY:
      printf("m:%s:%s:%u:%lld:%u", register_name(operand->mem.base),
             register_name(operand->mem.index), (unsigned)operand->mem.scale,
             (long long)operand->mem.disp.value, (unsigned)operand->size);
      return;
    case ZYDIS_OPERAND_TYPE_IMMEDIATE:
      printf("i:%lld:%llx", (long long)operand->imm.value.s,
             (unsigned long long)operand->imm.value.u);
      return;
    default:
      printf("x");
      return;
  }
}

/** Parses hex bytes from `line` into `bytes`, returning the count, -1 on bad hex, or -2 on overflow. */
static int parse_hex(const char *line, ZyanU8 *bytes, size_t capacity) {
  size_t count = 0;
  const char *p = line;
  while (*p != '\0') {
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
      p++;
    }
    if (*p == '\0') {
      break;
    }
    unsigned value = 0;
    int used = 0;
    if (sscanf(p, "%2x%n", &value, &used) != 1 || used == 0 || value > 0xff) {
      return -1;
    }
    if (count >= capacity) {
      return -2;
    }
    bytes[count++] = (ZyanU8)value;
    p += used;
  }
  return (int)count;
}

int main(int argc, char **argv) {
  if (argc != 2) {
    fprintf(stderr, "usage: %s <hex-lines-file>\n", argv[0]);
    return 2;
  }
  FILE *input = fopen(argv[1], "r");
  if (input == ZYAN_NULL) {
    fprintf(stderr, "cannot open %s\n", argv[1]);
    return 2;
  }

  ZydisDecoder decoder;
  if (ZYAN_FAILED(ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64))) {
    fprintf(stderr, "cannot initialize the Zydis decoder\n");
    return 2;
  }
  printf("V\t%08llx\n", (unsigned long long)ZydisGetVersion());

  /* Catalog bundles can run up to 4096 bytes (12,288 spaced hex chars per line). */
  static char line[32768];
  static ZyanU8 bytes[4096];
  /* The shortest instruction is one byte, so a buffer of `length` bytes holds at most
     `length` instructions. Sizing the arrays to the input buffer covers every bundle
     the parser accepts. */
  static ZydisDecodedInstruction decoded[sizeof bytes];
  static ZydisDecodedOperand decoded_operands[sizeof bytes][ZYDIS_MAX_OPERAND_COUNT];

  while (fgets(line, sizeof line, input) != ZYAN_NULL) {
    int length = parse_hex(line, bytes, sizeof bytes);
    if (length == -2) {
      printf("E\texceeds %zu-byte buffer\n", sizeof bytes);
      continue;
    }
    if (length < 0) {
      printf("E\tnot hex bytes\n");
      continue;
    }
    if (length == 0) {
      printf("E\tempty line\n");
      continue;
    }

    /* Decode the whole buffer, instruction by instruction, the way the verifier
       walks a leaf. A truncated trailing instruction is a failure. */
    ZyanUSize offset = 0;
    int count = 0;
    int failed = 0;
    while (offset < (ZyanUSize)length) {
      if (count >= (int)(sizeof decoded / sizeof decoded[0])) {
        failed = 1;
        break;
      }
      ZyanStatus status = ZydisDecoderDecodeFull(&decoder, bytes + offset, (ZyanUSize)length - offset,
                                                &decoded[count], decoded_operands[count]);
      if (ZYAN_FAILED(status)) {
        failed = 1;
        break;
      }
      if (decoded[count].length == 0) {
        failed = 1;
        break;
      }
      offset += decoded[count].length;
      count++;
    }
    if (failed) {
      printf("R\tdoes not decode\n");
      continue;
    }

    printf("A\t%d\n", count);
    ZyanUSize at = 0;
    for (int i = 0; i < count; i++) {
      const ZydisDecodedInstruction *instruction = &decoded[i];
      unsigned visible = 0;
      for (unsigned j = 0; j < (unsigned)instruction->operand_count; j++) {
        if (decoded_operands[i][j].visibility == ZYDIS_OPERAND_VISIBILITY_EXPLICIT) {
          visible++;
        }
      }
      printf("%llu\t%u\t%s\t%u", (unsigned long long)at, (unsigned)instruction->length,
             ZydisMnemonicGetString(instruction->mnemonic), visible);
      for (unsigned j = 0; j < (unsigned)instruction->operand_count; j++) {
        if (decoded_operands[i][j].visibility != ZYDIS_OPERAND_VISIBILITY_EXPLICIT) {
          continue;
        }
        printf("\t");
        print_operand(&decoded_operands[i][j]);
      }
      printf("\n");
      at += instruction->length;
    }
  }

  fclose(input);
  return 0;
}
