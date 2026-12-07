public class FixedCommand {
  public static void main(String[] ignored) throws Exception {
    new ProcessBuilder("printf", "%s", "e4e5-fixed-control").inheritIO().start().waitFor();
  }
}